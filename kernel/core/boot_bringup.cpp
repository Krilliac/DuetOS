// See boot_bringup.h. Mechanical extraction from main.cpp;
// behaviour and ordering are unchanged.

#include "util/adler32.h"
#include "util/base64.h"
#include "util/build_config.h"
#include "util/crc32.h"
#include "util/bmp.h"
#include "util/saturating.h"
#include "util/soft_double.h"
#include "util/soft_float.h"
#include "util/datetime.h"
#include "util/deflate.h"
#include "util/gzip.h"
#include "util/zip.h"
#include "util/jpeg.h"
#include "util/png.h"
#include "util/tga.h"
#include "util/types.h"
#include "util/unicode.h"
#include "util/vt_parser.h"
#include "acpi/acpi.h"
#include "acpi/slit.h"
#include "acpi/acpi_power.h"
#include "acpi/acpi_sci.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "acpi/ec.h"
#include "arch/aarch64/timer_arm64.h"
#include "arch/aarch64/exc_dispatch.h"
#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cet.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/kernel_simd_probe.h"
#include "arch/x86_64/fpu.h"
#include "arch/x86_64/cpu_mitigations.h"
#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/smbios.h"
#include "arch/x86_64/thermal.h"
#include "arch/x86_64/rapl.h"
#include "arch/x86_64/cpufreq.h"
#include "arch/x86_64/spi_flash.h"
#include "arch/x86_64/uefi_nvram.h"
#include "drivers/gpu/gpu_telemetry.h"
#include "drivers/net/nic_telemetry.h"
#include "net/wireless/reg_telemetry.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/lbr.h"
#include "arch/x86_64/nmi_watchdog.h"
#include "arch/x86_64/percpu_ops.h"
#include "arch/x86_64/pic.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/msr_safe.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/timer.h"
#include "cpu/cpuhp.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "cpu/percpu_counter.h"
#include "cpu/topology.h"
#include "debug/breakpoints.h"
#include "debug/hot_patch.h"
#include "debug/extable.h"
#include "debug/probes.h"
#include "debug/tripwire.h"
#include "debug/watch.h"
#include "drivers/audio/audio.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_jack.h"
#include "drivers/audio/hda_jack_inventory.h"
#include "subsystems/audio/audio_backend.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/gpu/cea861.h"
#include "drivers/gpu/cvt.h"
#include "drivers/gpu/display_power.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/edid.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/amd_gpu_cmds.h"
#include "drivers/gpu/gpu_resources.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "drivers/gpu/modeset.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/nvidia_gsp_fw.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/i2c_hid_task.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/touchpad.h"
#include "drivers/input/touchpad_hid.h"
#include "drivers/input/touchpad_ptp.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_crb_fde.h"
#include "drivers/tpm/tpm_measure.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/net/ath9k_htc.h"
#include "drivers/net/ath9k_htc_fw.h"
#include "drivers/net/ath9k_htc_upload.h"
#include "drivers/net/bcm43xx_fw.h"
#include "drivers/net/bcm43xx_upload.h"
#include "drivers/net/firmware_policy.h"
#include "drivers/net/iwlwifi_fw.h"
#include "drivers/net/iwlwifi_rings.h"
#include "drivers/net/iwlwifi_ucode_builder.h"
#include "drivers/net/iwlwifi_upload.h"
#include "drivers/net/mt76_fw.h"
#include "drivers/net/net.h"
#include "drivers/net/rtl88xx_fw.h"
#include "drivers/net/rtl88xx_upload.h"
#include "net/bluetooth/diag.h"
#include "net/drsh/drsh.h"
#include "net/cookies.h"
#include "net/http.h"
#include "net/http_pool.h"
#include "net/ipp.h"
#include "net/print_spooler.h"
#include "net/net_adv_selftest.h"
#include "net/ipv6_wire.h"
#include "net/name_resolver.h"
#include "net/rdp_listener.h"
#include "net/nfs.h"
#include "net/nfs_transport.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/bt_stack_selftest.h"
#include "net/bluetooth/btuart.h"
#ifdef DUETOS_BTUART_COM2_AUTOSTART
#include "drivers/serial/bt_uart16550.h"
#endif
#include "net/smb2.h"
#include "net/wireless/beacon.h"
#include "net/wireless/inventory.h"
#include "crypto/aes.h"
#include "crypto/aes_ccm.h"
#include "crypto/aes_gcm.h"
#include "crypto/aes_keywrap.h"
#include "crypto/asn1.h"
#include "crypto/bigint.h"
#include "crypto/hkdf.h"
#include "crypto/rsa.h"
#include "crypto/x509.h"
#include "net/x509_verify.h"
#include "crypto/hmac.h"
#include "crypto/pbkdf2.h"
#include "crypto/prf.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "crypto/ed25519.h"
#include "crypto/blake2s.h"
#include "crypto/chacha20_poly1305.h"
#include "net/wireless/ccmp.h"
#include "net/wireless/eapol.h"
#include "net/wireless/fourway.h"
#include "net/wireless/gcmp.h"
#include "net/wireless/mock_isp.h"
#include "net/wireless/mlme.h"
#include "net/wireless/regdb.h"
#include "net/wireless/test/wireless_dataplane_test.h"
#include "net/wireless/test/wireless_e2e_test.h"
#include "net/wireless/wdev.h"
#include "net/wireless/wifi_diag.h"
#include "net/wireless/wnetif.h"
#include "drivers/mei/mei.h"
#include "drivers/npu/npu.h"
#include "drivers/pci/pci.h"
#include "drivers/pci/smbus_i2c.h"
#include "drivers/psp/psp.h"
#include "drivers/virtio/virtio.h"
#include "drivers/power/power.h"
#include "env/autonomic.h"
#include "env/environment.h"
#include "env/neural_policy.h"
#include "env/policy_shield.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/usb_class_desc.h"
#include "drivers/usb/usb4.h"
#include "drivers/usb/usb4_pci.h"
#include "drivers/usb/msc_scsi.h"
#include "drivers/usb/msc_usb.h"
#include "drivers/usb/usb.h"
#include "drivers/usb/xhci.h"
#include "net/net_smoke.h"
#include "net/firewall.h"
#include "net/nat.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/tcp_bbr.h"
#include "net/tls.h"
#include "net/tls_socket.h"
#include "net/wireguard.h"
#include "subsystems/graphics/d2d_dwrite.h"
#include "subsystems/graphics/d2d_bridge.h"
#include "subsystems/graphics/d2d_syscall.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/graphics/graphics_vk_spirv.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "drivers/storage/raid.h"
#include "drivers/storage/sdhci_pci.h"
#include "fs/boot_slot.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/gpt.h"
#include "fs/system_volume.h"
#include "fs/installer.h"
#include "fs/io_uring.h"
#include "fs/ntfs.h"
#include "fs/page_cache_identity.h"
#include "fs/quota.h"
#include "fs/quota_bridge.h"
#include "fs/quota_policy.h"
#include "fs/updater.h"
#include "fs/pkg_manager.h"
#include "fs/pkg_vfs_store.h"
#include "apps/calculator.h"
#include "apps/about.h"
#include "apps/browser.h"
#include "apps/browser/assistant_backend.h"
#include "apps/browser/dock_surface.h"
#include "apps/browser/omnibox.h"
#include "security/mmio_restart_probe.h"
#include "security/privilege/arm_state.h"
#include "security/privilege/audit.h"
#include "security/privilege/broker.h"
#include "security/privilege/config.h"
#include "apps/browser/privileged/origin_predicate.h"
#include "security/privilege/scope.h"
#include "apps/browser/start_page.h"
#include "apps/browser/tab_strip.h"
#include "web/css.h"
#include "web/html.h"
#include "web/jpeg.h"
#include "web/js_dom.h"
#include "web/layout.h"
#include "web/paint.h"
#include "web/png.h"
#include "web/priv_binding.h"
#include "apps/calendar.h"
#include "apps/charmap.h"
#include "apps/clock.h"
#include "apps/notify_center.h"
#include "apps/devicemgr.h"
#include "apps/hexview.h"
#include "apps/sysmon.h"
#include "apps/files.h"
#include "apps/firewall.h"
#include "apps/dbg.h"
#include "apps/dbg_internal.h"
#include "apps/gfxdemo.h"
#include "apps/help.h"
#include "apps/imageview.h"
#include "apps/netstatus.h"
#include "apps/notes.h"
#include "apps/screenshot.h"
#include "apps/settings.h"
#include "apps/taskman.h"
#include "apps/terminal.h"
#include "apps/trash.h"
#include "web/js/engine.h"
#include "accessibility/screen_reader.h"
#include "accessibility/a11y_compositor.h"
#include "i18n/ime_input_bridge.h"
#include "i18n/live_ui_hooks.h"
#include "drivers/tty/pty.h"
#include "drivers/tty/devpts.h"
#include "drivers/video/console.h"
#include "drivers/video/contrast.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/osk.h"
#include "drivers/video/shadow.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/svg.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/self_test.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"
#include "drivers/video/splash.h"
#include "drivers/video/wallpaper.h"
#include "generated_chrome_font.h"
#include "generated_chrome_font_bold.h"
#include "generated_fallback_font_cjk.h"
#include "generated_fallback_font_latin.h"
#include "drivers/video/calendar.h"
#include "drivers/video/desktop_gadgets.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/magnifier.h"
#include "drivers/video/dialog.h"
#include "drivers/video/dnd.h"
#include "drivers/video/menu.h"
#include "drivers/video/modal_input.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/notify.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/widget.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/mount.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/poison.h"
#include "mm/poison_alloc.h"
#include "mm/zone.h"
#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "subsystems/win32/iocp_syscall.h"
#include "diag/boot_observe.h"
#include "diag/event_trace.h"
#include "diag/fault_inject.h"
#include "diag/fault_react.h"
#include "diag/panic_wait.h"
#include "diag/telemetry.h"
#include "diag/fix_journal.h"
#include "diag/kpath.h"
#include "diag/kpath_persist.h"
#include "diag/fix_journal_persist.h"
#include "diag/introspect.h"
#include "diag/selfthink.h"
#include "diag/selfthink_baselines.h"
#include "diag/selfthink_narrative.h"
#include "diag/selfthink_persist.h"
#include "env/autonomic_feedback.h"
#include "diag/gdb_server.h"
#include "diag/minidump.h"
#include "diag/perf_profile.h"
#include "diag/profiler.h"
#include "proc/checkpoint_io.h"
#include "diag/fma/diagnose.h"
#include "diag/hung_task.h"
#include "diag/kstat.h"
#include "diag/soft_lockup.h"
#include "ipc/kevent.h"
#include "ipc/kfile.h"
#include "ipc/kmailbox.h"
#include "ipc/kmutex.h"
#include "ipc/kobject.h"
#include "ipc/ksemaphore.h"
#include "ipc/kwaitable.h"
#include "ipc/named_kobjects.h"
#include "ipc/named_pipes.h"
#include "sync/adaptive_mutex.h"
#include "sync/lockdep.h"
#include "sync/rcu.h"
#include "sync/rwlock.h"
#include "sync/seqlock.h"
#include "sync/spinlock.h"
#include "time/clocksource.h"
#include "time/cyclic.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "time/timezone.h"
#include "diag/cleanroom_trace.h"
#include "security/argon2id.h"
#include "security/auth.h"
#include "security/auth_pentest.h"
#include "security/blake2b.h"
#include "security/chacha20_poly1305.h"
#include "security/persistence.h"
#include "security/broker.h"
#include "security/cap_audit.h"
#include "security/grace.h"
#include "security/me_psp_guard.h"
#include "security/rbac.h"
#include "security/secure_attention.h"
#include "security/kaslr.h"
#include "security/stack_canary.h"
#include "loader/firmware_loader.h"
#include "loader/firmware_package.h"
#include "diag/heartbeat.h"
#include "diag/stress_driver.h"
#include "log/klog.h"
#include "log/klog_persist.h"
#include "power/reboot.h"
#include "power/shutdown.h"
#include "power/suspend.h"
#include "security/login.h"
#include "core/boot_cmdline.h"
#include "core/boot_optins.h"
#include "core/boot_exec_gate.h"
#include "core/boot_safety_policy.h"
#include "core/init.h"
#include "core/livepatch.h"
#include "core/livepatch_elf.h"
#include "core/sys_checkpoint_livepatch.h"
#include "core/menu_dispatch.h"
#include "core/panic.h"
#include "core/serial_input.h"
#include "core/service.h"
#include "core/service_bootstrap_live.h"
#include "core/session_restore.h"
#include "syscall/cap_gate.h"
#include "proc/cgroup.h"
#include "proc/cgroup_fs.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "util/random.h"
#include "security/domain_dump.h"
#include "security/driver_domain.h"
#include "security/fault_domain.h"
#include "security/module.h"
#include "diag/diag_decode.h"
#include "diag/hexdump.h"
#include "util/result.h"
#include "util/result_check.h"
#include "util/string.h"
#include "proc/ring3_smoke.h"
#include "proc/lat_bench.h"
#include "proc/spawn.h"
#include "diag/runtime_checker.h"
#include "diag/ubsan.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/ring3_smoke.h"
#include "subsystems/linux/syscall.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/win32/apc_selftest.h"
#include "subsystems/win32/custom_selftest.h"
#include "subsystems/win32/dir_syscall.h"
#include "subsystems/win32/heap_selftest.h"
#include "subsystems/win32/job_syscall.h"
#include "subsystems/win32/section.h"
#include "subsystems/win32/vmap_selftest.h"
#include "subsystems/win32/gdi_objects.h"
#include "subsystems/win32/nt_coverage.h"
#include "subsystems/win32/registry.h"
#include "subsystems/win32/registry_hive_store.h"
#include "subsystems/win32/token_syscall.h"
#include "subsystems/win32/win32_controls.h"
#include "subsystems/win32/controls_dispatch.h"
#include "subsystems/win32/controls_syscall.h"
#include "subsystems/win32/window_syscall.h"
#include "loader/apiset_static.h"
#include "loader/sxs_dll.h"
#include "loader/compat_shim.h"
#include "loader/dll_loader.h"
#include "loader/elf_loader.h"
#include "shell/shell.h"
#include "syscall/syscall.h"
#include "virt/vmx_svm.h"
#include "virt/vmm_device.h"
#include "mm/kheap.h"
#include "mm/slab.h"
#include "mm/kstack.h"
#include "mm/multiboot2.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "../../boot/uefi/boot_info.h"
#include "sched/idle.h"
#include "sched/sched.h"
#include "sched/workpool.h"
#include "security/attack_sim.h"
#include "security/canary.h"
#include "security/event_ring.h"
#include "security/guard.h"
#include "security/seal_boot.h"
#include "security/ir_runbook.h"
#include "security/password_hash.h"
#include "security/pentest_gui.h"
#include "security/policy.h"
#include "security/purple_team.h"
#include "security/session_switch.h"
#include "test/smoke_profile.h"
#include "core/boot_bringup.h"

namespace duetos::core
{

namespace
{

// Storage for the chrome font handle. Populated by the
// chrome-font-load initcall once at boot inside BootBringupDesktop;
// outlives the registration because TtfChromeFontSet stores a
// borrowed pointer, so it must have static storage duration.
constinit duetos::drivers::video::TtfFont g_chrome_font_storage{};

// Storage for the chrome bold font handle. Same lifetime contract as
// g_chrome_font_storage — populated by the chrome-font-bold-load
// initcall, borrowed by TtfChromeBoldSet, must live for the kernel's
// lifetime. When ChromeTextDraw is called with ChromeTextWeight::Bold,
// the TTF dispatch path picks this face up.
constinit duetos::drivers::video::TtfFont g_chrome_bold_font_storage{};
// Parsed handles of the two chrome fallback fonts (Noto subsets). Written
// once by the chrome-font-fallback-load initcall; the TTF registry keeps
// borrowed pointers to them for the life of the kernel.
constinit duetos::drivers::video::TtfFont g_fallback_latin_font_storage{};
constinit duetos::drivers::video::TtfFont g_fallback_cjk_font_storage{};

// Expensive boot self-tests (heavy asymmetric crypto: RSA, RSA-4096 +
// ECDSA P-256/P-384 X.509 chain verify, Argon2id password hashing, TLS
// handshakes) cost ~200 s under QEMU TCG. That blows the budget in BOTH
// directions: it makes an interactive boot crawl AND it eats the CI
// smoke job's entire timeout, so it must NOT be tied to the smoke
// profile. They are therefore OFF by default everywhere — normal boot
// AND the CI smoke gate — and run ONLY behind an explicit opt-in:
//   - the kernel cmdline token `selftests=full`.
// A dedicated/nightly full-verification job (or a developer chasing a
// crypto regression) passes `selftests=full` and budgets the longer
// timeout; the fast smoke gate stays fast. The smoke harness asserts no
// crypto sentinels, so skipping them under smoke breaks no CI check.
// Set once at the top of BootBringupKernelServices (which has the
// cmdline) before the crypto cluster in BootBringupDevices runs. Gated
// by DUETOS_BOOT_SELFTEST_CI (see below).
constinit bool g_expensive_selftests = false;

// Operator opt-in (`uefi-getvar` on the cmdline) to call the firmware's
// GetVariable in physical mode and read BootOrder. Off by default — the
// firmware call is the one risky operation in the UEFI reader, so a normal
// boot never makes it. Set in BootBringupKernelServices, consumed by the
// UEFI telemetry probe in BootBringupDevices.
constinit bool g_uefi_read_vars = false;
// `xhci-restart-selftest` on the cmdline: restart the xHCI driver once after
// bring-up and check the controller-wide frames come back (QEMU smoke only).
constinit bool g_xhci_restart_selftest = false;

// Resolved physical address of the Multiboot2 info structure populated during
// `BootBringupEarly`: raw handoff pointer on GRUB/Multiboot2 boots, or
// `DuetosBootInfo::mb_info_phys` on direct UEFI handoff.
constinit duetos::uptr g_resolved_mb_info_phys = 0;

// Set once, with a release store, right after BootBringupDevices' one-shot
// /disk/N mount loop. The boot-time exec tasks (peexec / elfexec) load it with
// acquire before they trust the mount table: every VfsMount the boot thread
// issued before the store (/tmp in BootBringupKernelServices, /disk/N in the
// loop) is then visible to their unlocked VfsMountResolve reads. Never cleared.
constinit bool g_boot_disk_mounts_published = false;

bool CmdlineEnablesExpensiveSelfTests(const char* cmdline)
{
    // Explicit opt-in ONLY. Deliberately not triggered by `smoke=` —
    // the CI smoke gate must stay fast (these tests eat its whole
    // timeout). A full-verification run passes `selftests=full`.
    return CmdlineContains(cmdline, "selftests=full");
}

} // namespace

// Wrap a heavy self-test so it runs only under an explicit
// `selftests=full` opt-in (OFF in normal boots and the CI smoke gate).
// Expands inside namespace duetos::core, so the unqualified
// g_expensive_selftests resolves to the anonymous-namespace flag above.
// Nests DUETOS_BOOT_SELFTEST, so release builds still drop the call
// entirely via the kBootSelfTests compile gate.
#define DUETOS_BOOT_SELFTEST_CI(call)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (g_expensive_selftests)                                                                                     \
        {                                                                                                              \
            DUETOS_BOOT_SELFTEST(call);                                                                                \
        }                                                                                                              \
    } while (0)

__attribute__((no_stack_protector, noinline)) void BootBringupEarly(duetos::u32 multiboot_magic,
                                                                    duetos::uptr multiboot_info)
{
    using namespace duetos::arch;
    using namespace duetos::mm;

    // Rotate the boot-time stack canary to CPUID-gated CSPRNG / mixed-RDTSC
    // entropy BEFORE entering any stack-protected early helpers, bringing up
    // APs, or installing the IDT. `no_stack_protector` + `noinline` guarantee
    // BootBringupEarly's return to `kernel_main` does not compare against the
    // pre-rotation cookie (and `kernel_main` itself never returns).
    duetos::core::RandomizeStackCanary();

    SerialInit();
    SerialWrite("[boot] DuetOS kernel reached long mode.\n");
    SerialWrite("[boot] stack canary randomized (source=");
    SerialWrite(duetos::core::StackCanaryEntropySourceName());
    SerialWrite(")\n");

    // Resolve direct UEFI handoff (`kDuetosUefiBootMagic` + `DuetosBootInfo`)
    // vs legacy Multiboot2 handoff BEFORE reading cmdline or parsing mmap.
    duetos::uptr mb_info_phys = multiboot_info;
    bool uefi_handoff_valid = false;
    bool has_boot_layout = false;
    duetos::mm::FrameAllocatorBootLayout boot_layout{};
    if (multiboot_magic == duetos::boot::kDuetosUefiBootMagic)
    {
        if (multiboot_info != 0 && multiboot_info <= duetos::mm::kDirectMapBytes - sizeof(duetos::boot::DuetosBootInfo))
        {
            const auto* bi = reinterpret_cast<const duetos::boot::DuetosBootInfo*>(multiboot_info);
            if (duetos::boot::ValidateDuetosBootInfo(bi))
            {
                uefi_handoff_valid = true;
                mb_info_phys = static_cast<duetos::uptr>(bi->mb_info_phys);
                duetos::security::KaslrSetAppliedSlide(bi->kaslr_slide);
                if (bi->kaslr_slide != 0ULL)
                {
                    const duetos::u64 linked_end = bi->kernel_linked_end_phys != 0ULL
                                                       ? bi->kernel_linked_end_phys
                                                       : (bi->kernel_phys_end - bi->kaslr_slide);
                    duetos::mm::SetKernelPhysSlide(duetos::boot::kKernelLinkedMinPhys, linked_end, bi->kaslr_slide);
                }
                boot_layout.kaslr_slide = bi->kaslr_slide;
                boot_layout.kernel_phys_base = bi->kernel_phys_base;
                boot_layout.kernel_phys_end = bi->kernel_phys_end;
                boot_layout.kernel_blob_phys_base = bi->kernel_blob_phys_base;
                boot_layout.kernel_blob_phys_end = bi->kernel_blob_phys_end;
                boot_layout.kernel_linked_end_phys = bi->kernel_linked_end_phys;
                boot_layout.uefi_reserved_base = bi->uefi_reserved_base;
                boot_layout.uefi_reserved_end = bi->uefi_reserved_end;
                has_boot_layout = true;
            }
            else
            {
                mb_info_phys = 0;
            }
        }
        else
        {
            mb_info_phys = 0;
        }
    }
    g_resolved_mb_info_phys = mb_info_phys;

    // Detect an external debugger host (duetos-vmm --gdb adds
    // "debugstub=1" to the cmdline). Parsed here — early, while the low
    // Multiboot2 info page is still identity-mapped, which also primes the
    // FindBootCmdline cache for later callers. When set, the kernel stands
    // down its boot-time int3 / hardware-breakpoint / watchpoint self-tests
    // below: those execute int3 / arm DR slots, which the host debugger
    // intercepts as #BP/#DB and would wedge or corrupt the boot.
    duetos::core::DebugStubInit(duetos::core::FindBootCmdline(mb_info_phys));
    if (duetos::core::DebugStubAttached())
    {
        SerialWrite("[boot] debug stub attached — standing down int3/DR boot "
                    "self-tests (host owns #BP/#DB)\n");
    }

    duetos::core::BootSafetyPolicyInit(duetos::core::FindBootCmdline(mb_info_phys));
    // `loglevel=` takes effect from here, so `loglevel=d` brings the raw
    // serial trace (SerialTraceEnabled) back on a release boot.
    {
        const char* cmdline = duetos::core::FindBootCmdline(mb_info_phys);
        for (duetos::u32 level = 0; level < 5; ++level)
        {
            if (duetos::core::CmdlineMatches(cmdline, "loglevel", duetos::core::kBootLogLevelShort[level]) ||
                duetos::core::CmdlineMatches(cmdline, "loglevel", duetos::core::kBootLogLevelLong[level]))
            {
                duetos::core::SetLogThreshold(static_cast<duetos::core::LogLevel>(level));
            }
        }
    }
    {
        const auto policy = duetos::core::BootSafetyPolicyGet();
        if (policy.nomodeset)
        {
            duetos::drivers::gpu::SetSafeMode(true);
            duetos::drivers::gpu::amd::SetSafeMode(true);
        }
        if (policy.no_disk_write)
        {
            duetos::drivers::storage::NvmeSetNoDiskWrite(true);
            duetos::drivers::storage::AhciSetNoDiskWrite(true);
        }
        {
            duetos::arch::SerialLineGuard line;
            SerialWrite("[boot] safety-policy safe=");
            SerialWrite(policy.safe_mode ? "1" : "0");
            SerialWrite(" nomodeset=");
            SerialWrite(policy.nomodeset ? "1" : "0");
            SerialWrite(" no_disk_write=");
            SerialWrite(policy.no_disk_write ? "1" : "0");
            SerialWrite(" hw_probe=");
            SerialWrite(policy.hw_probe ? "1" : "0");
            SerialWrite(" iommu=");
            SerialWrite(duetos::core::BootIommuModeName(policy.iommu_mode));
            SerialWrite("\n");
        }
    }

    // Parse the learned-autonomic-policy knobs from the same cmdline
    // (cache is now primed). Sets constinit globals read much later by
    // the env-monitor tick:
    //   autonomic=off|shadow|live  — policy participation mode
    //   shields=on|off             — safety-shield master (off boots
    //                                straight into un-shielded policy
    //                                data collection during testing)
    duetos::env::PolicyConfigInitFromCmdline(duetos::core::FindBootCmdline(mb_info_phys));

    // klog online as early as Serial. Run the synthetic multi-severity
    // sanity lines only when boot self-tests are compiled in so release
    // boots do not start with fabricated [W]/[E]/[C] alarms.
    DUETOS_BOOT_SELFTEST(duetos::core::KLogSelfTest());

    // Build-flavor banner. Single line so the boot log reader can
    // see at a glance which preset produced this image — useful
    // when crash reports come in from different builds. The
    // sub-knobs match the ones declared in CMakeLists.txt and
    // surfaced by build_config.h.
    {
        duetos::arch::SerialLineGuard line;
        SerialWrite("[boot] DuetOS build flavor: ");
        SerialWrite(duetos::core::BuildFlavorName());
        if constexpr (duetos::core::kAssertsEnabled)
        {
            SerialWrite(" +asserts");
        }
        if constexpr (duetos::core::kBootSelfTests)
        {
            SerialWrite(" +selftests");
        }
        if constexpr (duetos::core::kLockOrderAudit)
        {
            SerialWrite(" +lockaudit");
        }
        if constexpr (duetos::core::kCapAuditMode == duetos::core::CapAuditMode::Full)
        {
            SerialWrite(" +capaudit=full");
        }
        else if constexpr (duetos::core::kCapAuditMode == duetos::core::CapAuditMode::Sample)
        {
            SerialWrite(" +capaudit=sample");
        }
        if constexpr (duetos::core::kUbsanRuntime)
        {
            SerialWrite(" +ubsan");
        }
        if constexpr (duetos::core::kKasanDiagnostics)
        {
            SerialWrite(" +kasan");
        }
        if constexpr (duetos::core::kKaslrEnabled)
        {
            SerialWrite(" +kaslr");
        }
        if constexpr (duetos::core::kKlogCompileFloor == 0)
        {
            // Trace-level call sites compiled in. Worth surfacing —
            // operators looking at a forensic-release banner expect to
            // see this so they know `loglevel t` will produce output.
            SerialWrite(" +trace");
        }
        SerialWrite("\n");
    }

    // KARL — Kernel Address Randomized Link. When ON, the kernel's
    // per-TU link order was randomized with the printed seed; a
    // panic dump needs the matching `kernel.symbols` map (emitted
    // next to the kernel ELF / under /boot on the ISO) to decode
    // RIPs back to function names. When OFF, every build of this
    // commit lays symbols at the same offsets and a stock nm of
    // the kernel ELF suffices.
    if constexpr (duetos::core::kKarlEnabled)
    {
        duetos::arch::SerialLineGuard line;
        SerialWrite("[boot] karl=seed=");
        SerialWriteHex(duetos::core::kKarlBuildSeed);
        SerialWrite("\n");
    }
    else
    {
        SerialWrite("[boot] karl=disabled\n");
    }

    constexpr duetos::u32 kMultiboot2BootMagic = 0x36D76289;
    if (multiboot_magic == kMultiboot2BootMagic)
    {
        SerialWrite("[boot] Multiboot2 handoff verified.\n");
    }
    else if (multiboot_magic == duetos::boot::kDuetosUefiBootMagic)
    {
        if (uefi_handoff_valid)
        {
            if constexpr (duetos::core::kIsDebugBuild)
            {
                SerialWrite("[boot] UEFI handoff verified (kaslr_slide=");
                SerialWriteHex(duetos::security::KaslrGetKernelSlide());
                SerialWrite(").\n");
            }
            else
            {
                SerialWrite("[boot] UEFI handoff verified (kaslr=");
                SerialWrite(duetos::security::KaslrGetKernelSlide() != 0ULL ? "active" : "none");
                SerialWrite(").\n");
            }
        }
        else
        {
            SerialWrite("[boot] WARNING: UEFI boot magic with invalid DuetosBootInfo.\n");
        }
    }
    else
    {
        SerialWrite("[boot] WARNING: unexpected boot magic.\n");
    }

    SerialWrite("[boot] Probing CPU features.\n");
    duetos::arch::CpuInfoProbe();
    // Hard-stop gate on the baseline x86_64 features the kernel
    // unconditionally uses (FPU/SSE/SSE2, TSC, MSR, APIC, PAE, NX,
    // LongMode). On a CPU missing any of these the kernel would
    // otherwise triple-fault on the first dependent code path —
    // most commonly the EFER.NXE write inside PagingInit on a
    // pre-K8/Yonah part with no XD support. Failing loudly here
    // with a named-missing-feature banner is the difference
    // between "boots on this machine" and "silent reboot loop."
    duetos::arch::CpuMinimumFeatureGate();
    duetos::arch::CpuMitigationsProbe();
    duetos::arch::CetProbe();
    DUETOS_BOOT_SELFTEST(duetos::arch::CetSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::arch::aarch64::Aarch64CoreSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::arch::aarch64::Aarch64PlatformSelfTest());
    duetos::arch::FpuInit();
    duetos::arch::AsmEntryAnchorReport();

    SerialWrite("[boot] Detecting hypervisor.\n");
    duetos::arch::HypervisorProbe();
    DUETOS_BOOT_SELFTEST(duetos::virt::HypervisorSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::virt::VmmDeviceSelfTest());

    // The MSR sensor probes (thermal / RAPL / cpufreq) used to run
    // here. They now PROBE their MSRs through `arch::ReadMsrSafe`
    // instead of predicting availability from the vendor string, so
    // they must run after the kernel extable carries the rdmsr
    // recovery row — see the "Bringing up kernel extable" block
    // below, which is where they moved to.

    // Phase::Earlycon — utility-primitive self-tests (Result /
    // String / Hexdump / VaRegion). All four panic on failure, so
    // each adapter just calls + returns Ok. Registered here rather
    // than in their own TUs because there is no `_init_array`
    // invocation yet (see init.h's trailing NOTE) — when a future
    // slice wires `_init_array`, these registrations migrate into
    // the source TUs alongside the test definitions and
    // `kernel_main` keeps only the `RunPhase(...)` line.
    // (A1-followup, 2026-04-27.)
    //
    // The four Earlycon adapters are pure self-tests — they don't
    // double as init code, so a release build with
    // `kBootSelfTests == false` skips them entirely. The
    // `if constexpr` makes the registration AND the self-test
    // body dead code that the optimizer drops; the boot log loses
    // four lines but gains ~one millisecond on a slow VM.
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Earlycon, "result-selftest",
                                              []()
                                              {
                                                  SerialWrite("[boot] Exercising Result<T,E> + TRY primitives.\n");
                                                  duetos::core::ResultSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Earlycon, "string-selftest",
                                              []()
                                              {
                                                  SerialWrite(
                                                      "[boot] Exercising freestanding memset/memcpy/memmove.\n");
                                                  duetos::core::StringSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Earlycon, "hexdump-selftest",
                                              []()
                                              {
                                                  SerialWrite(
                                                      "[boot] Exercising kernel-VA range + hexdump formatters.\n");
                                                  duetos::core::HexdumpSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(
            duetos::core::Phase::Earlycon, "varegion-selftest",
            []()
            {
                SerialWrite("[boot] Exercising VA-region classifier (panic / trap dump annotation).\n");
                duetos::core::VaRegionSelfTest();
                return duetos::core::Result<void>{};
            });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Earlycon), "boot", "RunPhase Earlycon");

    // One-shot mm-map anchor for every later panic dump. The region
    // tags on cr2/rsp/rbp/rip in a crash record map back to the
    // ranges printed here without forcing the operator to consult
    // paging.h / kstack.h / linker.ld separately.
    duetos::core::WriteMmMapSummary();

    SerialWrite("[boot] Exercising process / capability helpers.\n");
    DUETOS_BOOT_SELFTEST(duetos::core::ProcessSelfTest());
    DUETOS_BOOT_SELFTEST((
        []()
        {
            if (!duetos::core::AuthorizationSelfTest())
            {
                KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2230u);
                duetos::core::Panic("proc/authorization", "AuthorizationSelfTest failed");
            }
            SerialWrite("[authorization-selftest] PASS\n");
        })());
    DUETOS_BOOT_SELFTEST((
        []()
        {
            if (!duetos::core::CredentialSelfTest())
            {
                KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2231u);
                duetos::core::Panic("proc/credentials", "CredentialSelfTest failed");
            }
            SerialWrite("[credentials-selftest] PASS\n");
        })());
    DUETOS_BOOT_SELFTEST(duetos::proc::cgroup::RtCgroupSelfTest());
    duetos::proc::cgroup::CgroupFsInit();
    DUETOS_BOOT_SELFTEST(duetos::proc::cgroup::CgroupFsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::linux::CgroupLinuxSelfTest());

    SerialWrite("[boot] Exercising PE app-compat sidecar parser.\n");
    DUETOS_BOOT_SELFTEST(duetos::core::compat::SelfTest());

    SerialWrite("[boot] Exercising API-set contract table.\n");
    DUETOS_BOOT_SELFTEST(duetos::loader::ApiSetSelfTest());

    SerialWrite("[boot] Exercising side-by-side DLL path resolution.\n");
    DUETOS_BOOT_SELFTEST(duetos::loader::SxsSelfTest());

    SerialWrite("[boot] Exercising A/B boot-slot state machine.\n");
    DUETOS_BOOT_SELFTEST(duetos::fs::boot_slot::SelfTest());

    // IocpSelfTest used to run here, but its KObject-promotion
    // half calls IocpCreate → KMalloc, which needs the kernel
    // heap to be live. KernelHeapInit doesn't run until later
    // (see "Bringing up kernel heap" below) so the early call
    // panicked with "kheap OOM?" on every boot. The self-test
    // is now registered as a Heap-phase initcall down at the
    // KernelHeapInit site, where the heap is guaranteed online.

    SerialWrite("[boot] Exercising kernel registry helpers.\n");
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::registry::RegistrySelfTest());

    SerialWrite("[boot] Seeding kernel entropy pool.\n");
    duetos::core::RandomInit();
    DUETOS_BOOT_SELFTEST(duetos::core::RandomSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::Crc32SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::Base64SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::SaturatingSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::vt::VtParserSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::Sf32SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::Sf64SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::arch::RaplSelfTest());
    // CpuFreqSelfTest deliberately runs later, with the sensor probes,
    // because it now asserts an invariant on a LIVE reading and the
    // live path needs the rdmsr extable row registered first.
    DUETOS_BOOT_SELFTEST(duetos::arch::SpiFlashSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::GpuTelemetrySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::NicTelemetrySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::RegTelemetrySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::arch::UefiNvramSelfTest());

    // KASLR — compute the candidate slide from the now-seeded entropy
    // pool. The slide isn't applied to the kernel image yet (that
    // depends on a PIE-build + relocation slice landing), but every
    // consumer of `KaslrGetKernelSlide` reads from one source of truth
    // so the day the slide-application stub lands, no audit pass is
    // needed. See wiki/security/Linux-CVE-Audit.md class II.
    duetos::security::KaslrInit();
    DUETOS_BOOT_SELFTEST(duetos::security::KaslrSelfTest());
    // Stack canary rotation already completed at entry to `BootBringupEarly`
    // via `RandomizeStackCanary()` while single-CPU and prior to IDT / AP
    // bring-up (never re-randomize inside `kernel_main` mid-flight).

    SerialWrite("[boot] Installing kernel GDT.\n");
    GdtInit();

    SerialWrite("[boot] Installing IDT (all 256 vectors).\n");
    IdtInit();

    SerialWrite("[boot] Installing TSS + IST stacks (#DF / #MC / #NMI).\n");
    TssInit();
    IdtSetIst(2, kIstNmi);           // #NMI
    IdtSetIst(8, kIstDoubleFault);   // #DF
    IdtSetIst(18, kIstMachineCheck); // #MC

    SerialWrite("[boot] Installing syscall gate (int 0x80, DPL=3).\n");
    duetos::core::SyscallInit();

    // Phase::Idt — Slice-80 trap surface check. Issues an int3
    // (kernel-mode #BP, must recover via
    // TrapResponse::LogAndContinue) and an int 0x42 (spurious
    // vector, must recover via TrapDispatch's spurious branch).
    // If either regresses the kernel halts here and the boot log
    // shows the cause. (A1-followup, 2026-04-28.)
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Idt, "traps-selftest",
                                              []()
                                              {
                                                  TrapsSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Idt), "boot", "RunPhase Idt");

#ifdef DUETOS_GDB_SERVER
    // Wire COM2 to the in-kernel GDB stub as early as possible —
    // immediately after the IDT comes online so the trap-dispatch
    // path (which routes int3 / #DB into the stop loop) is itself
    // armed. Gated behind DUETOS_GDB_SERVER because a wired stub
    // with no attached debugger would hang the kernel on the
    // first int3 (the stop loop blocks waiting for packets that
    // will never arrive).
    duetos::diag::gdb::GdbServerInitCom2();
    SerialWrite("[gdb-stub] COM2 wired (115200 8N1) — connect via QEMU's tcp::1234 server\n");
#endif

    // The DUETOS_GDB_DEMO int3 fires LATER in kernel_main, after
    // BpInit() (so debug::BpInstallSoftware works — GDB's Z0
    // patches int3 into .text via that subsystem, which itself
    // needs paging.SetPteFlags4K to flip the page writable, which
    // needs paging.SplitPsPage to split the boot 2 MiB
    // superpage). Wiring the demo too early panics with
    // `mm/paging: SplitPsPage: PML4 entry not present` because
    // PagingInit hasn't installed g_pml4 yet.

    // Kernel extable — scoped fault recovery. Register before any
    // subsystem tries to install its own rows; the user-copy
    // helpers are always entry 0 / 1.
    SerialWrite("[boot] Bringing up kernel extable.\n");
    duetos::arch::TrapsRegisterExtable();
    DUETOS_BOOT_SELFTEST(duetos::debug::ExtableSelfTest());
    // Fault-recoverable wrmsr / rdmsr — covers the wrmsr inside
    // `arch::WriteMsrSafe`, used by the LAPIC IPI path so an
    // intermittent KVM/QEMU #GP on the x2APIC ICR doesn't
    // recursive-halt the BSP, and the rdmsr inside
    // `arch::ReadMsrSafe`, which every MSR sensor probe below uses
    // to ASK the part whether an MSR exists rather than guess from
    // the vendor string. See arch/x86_64/msr_safe.{h,cpp,S}.
    duetos::arch::RegisterMsrSafeExtable();
    DUETOS_BOOT_SELFTEST(duetos::arch::MsrSafeSelfTest());

    // MSR sensor probes. They depend on the rdmsr extable row above
    // (a probe of an absent MSR takes a #GP that the row recovers),
    // which is why they run here rather than alongside the other
    // CPUID-only probes in the earlier bring-up block.
    SerialWrite("[boot] Reading MSR thermals.\n");
    duetos::arch::ThermalProbe();
    DUETOS_BOOT_SELFTEST(duetos::arch::ThermalSelfTest());

    SerialWrite("[boot] Reading RAPL power telemetry.\n");
    duetos::arch::RaplProbe();

    SerialWrite("[boot] Reading CPU frequency telemetry.\n");
    duetos::arch::CpuFreqProbe();
    DUETOS_BOOT_SELFTEST(duetos::arch::CpuFreqSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::arch::CpuFreqControlSelfTest());

    // Fault-domain registry self-test. Registers a toy domain,
    // restarts it twice, checks counters. Real driver domains are
    // registered later in boot once their subsystems are up.
    DUETOS_BOOT_SELFTEST(duetos::core::FaultDomainSelfTest());

    // Self-defensive fault-reaction dispatcher. Verifies the
    // policy + floor + decay paths against a toy domain so a
    // regression in the dispatcher is loud at boot rather than
    // discovered the next time a real driver hits a fault.
    DUETOS_BOOT_SELFTEST(duetos::diag::FaultReactSelfTest());

    // Per-driver fault-domain extension self-test (plan E3).
    // Wraps the core fault-domain registry with a driver-tag
    // convention; demo register/restart cycle.
    DUETOS_BOOT_SELFTEST(duetos::security::DriverDomainSelfTest());

    // Module lifecycle layer over FaultDomain. Verifies the
    // ModuleState transitions (Stopped/Running/Crashed), the
    // refusal paths (start-when-Running, stop-when-Stopped),
    // and the init-failure recovery edge.
    DUETOS_BOOT_SELFTEST(duetos::security::ModuleSelfTest());

    // Per-domain non-fatal crash dump emitter. Verifies the
    // Begin/End pair, the recent-dumps ring, and the replay
    // path. Output to COM1 is a witness of the dump format.
    DUETOS_BOOT_SELFTEST(duetos::security::DomainDumpSelfTest());

    // Register one real driver as a driver fault domain
    // (plan E3-followup, 2026-04-28). The soft-lockup detector
    // has a clean Enable/Disable pair so it's the natural first
    // candidate; other drivers register as their teardown
    // story matures. `RestartDriverDomain("soft-lockup")` from
    // the shell now drives the detector through a clean
    // disable+enable cycle.
    duetos::security::RegisterDriverDomain(
        "soft-lockup",
        []() -> ::duetos::core::Result<void>
        {
            duetos::diag::SoftLockupEnable();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::diag::SoftLockupDisable();
            return {};
        });
    // Lockdep as a driver domain (E3-followup, 2026-04-28).
    // Restart re-baselines the edge graph + clears the held
    // stack — useful after triaging a noisy boot to start
    // fresh without rebooting.
    duetos::security::RegisterDriverDomain(
        "lockdep",
        []() -> ::duetos::core::Result<void>
        {
            duetos::sync::LockdepRegisterCanonicalClasses();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::sync::LockdepReset();
            return {};
        });
    // Event-trace + perf-profile as driver domains. Restart
    // wipes the relevant ring so an operator can re-baseline
    // before kicking off a measurement run.
    duetos::security::RegisterDriverDomain(
        "event-trace", []() -> ::duetos::core::Result<void> { return {}; },
        []() -> ::duetos::core::Result<void>
        {
            duetos::diag::EventTraceReset();
            return {};
        });
    duetos::security::RegisterDriverDomain(
        "perf", []() -> ::duetos::core::Result<void> { return {}; },
        []() -> ::duetos::core::Result<void>
        {
            duetos::diag::PerfReset();
            return {};
        });
    // NMI watchdog as a driver domain. Restart cycles
    // Disable + Init — useful if a long-running diagnostic
    // session needs the watchdog quiet for a window then
    // re-armed.
    duetos::security::RegisterDriverDomain(
        "nmi-watchdog",
        []() -> ::duetos::core::Result<void>
        {
            duetos::arch::NmiWatchdogInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::arch::NmiWatchdogDisable();
            return {};
        });
    // Cleanroom-trace ring (separate from event_trace; older
    // syscall flight-recorder). Has a clean-clear API; restart
    // wipes the buffer.
    duetos::security::RegisterDriverDomain(
        "cleanroom-trace", []() -> ::duetos::core::Result<void> { return {}; },
        []() -> ::duetos::core::Result<void>
        {
            duetos::core::CleanroomTraceClear();
            return {};
        });
    // Runtime checker — boot-baseline + per-scan integrity checks.
    // Restart re-captures the baseline (control regs, IDT/GDT
    // hashes, .text spot hashes, etc.) — useful after an operator
    // legitimately mutated something the checker would otherwise
    // flag, e.g. swapping a stale IDT entry during a triage
    // session. Teardown clears the baseline-captured gate so the
    // next init's KASSERT passes.
    duetos::security::RegisterDriverDomain(
        "runtime-checker",
        []() -> ::duetos::core::Result<void>
        {
            duetos::core::RuntimeCheckerInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::core::RuntimeCheckerTeardown();
            return {};
        });
    // Breakpoint subsystem — software int3 + hardware DR-slot
    // tables backing the kernel debugger and GDB stub. Restart
    // disarms every DR slot, drops every table row, and clears
    // the inited flag so a fresh BpInit runs cleanly. Useful
    // after a flaky GDB session left orphaned int3 traps the
    // operator wants to clear without rebooting.
    duetos::security::RegisterDriverDomain(
        "breakpoints",
        []() -> ::duetos::core::Result<void>
        {
            duetos::debug::BpInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::debug::BpTeardown();
            return {};
        });
    // Linear framebuffer — the firmware-handoff direct-pixel
    // surface every console / splash / compositor path lowers
    // onto. Restart is useful after a mode-set attempt left the
    // surface in a half-configured state.
    //
    // Like "pci" below, the init hook is the whole cycle and the
    // teardown hook is a deliberate no-op: teardown, re-init and
    // the modeset resync run under one CompositorLock hold, so no
    // compose is in flight when the surface goes away and none
    // ever sees it offline or at the wrong geometry (its shadow
    // would be sized for the wrong surface).
    //
    // FramebufferReinit brings back the boot-time geometry. After
    // a runtime Bochs modeset the controller is in another mode,
    // so the re-init alone would shear the screen and leave
    // Settings comparing against a geometry nothing displays;
    // DisplayResyncFramebufferAfterRestart binds the framebuffer
    // back to the mode the controller shows.
    //
    // The restart runs in task context with the lock free: shell
    // commands are submitted outside it, and the boot probe runs
    // before the UI threads exist.
    duetos::security::RegisterDriverDomain(
        "framebuffer",
        []() -> ::duetos::core::Result<void>
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::FramebufferTeardown();
            duetos::drivers::video::FramebufferReinit();
            (void)duetos::drivers::gpu::DisplayResyncFramebufferAfterRestart();
            duetos::drivers::video::CompositorUnlock();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return {}; });
    // PCI bus enumeration — the parent of every PCIe device
    // driver in the tree. Restart is useful after the operator
    // hot-plugs a device through QEMU's monitor (or a real
    // PCIe slot) and wants the device table re-walked without
    // rebooting; downstream drivers (nvme / ahci / xhci /
    // e1000 / gpu) need their own restarts to pick up the new
    // BAR / MSI-X assignments. The init hook is the whole atomic
    // cycle (PciRescan: teardown + enumerate under one PCI cycle
    // ownership), so a restart never leaves readers an empty table
    // between two hooks; the teardown hook is a deliberate no-op.
    duetos::security::RegisterDriverDomain(
        "pci",
        []() -> ::duetos::core::Result<void>
        {
            duetos::drivers::pci::PciRescan();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return {}; });
    // AHCI / SATA — the storage controller for every
    // pre-NVMe drive in the supported HW matrix. Restart
    // frees per-port DMA scratch buffers + re-walks PCI for
    // newly-attached SATA drives. Block-device handles leak
    // until the block layer grows an Unregister (documented
    // in AhciTeardown).
    duetos::security::RegisterDriverDomain(
        "ahci",
        []() -> ::duetos::core::Result<void>
        {
            duetos::drivers::storage::AhciInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::drivers::storage::AhciTeardown();
            return {};
        });
    // Wave-1 fault-domain registrations are now self-registered
    // via KERNEL_INITCALL(Drivers, "<name>.module", ...) at each
    // driver's TU — picked up by the `RunPhase(Phase::Drivers)`
    // call later in this function. Migrated subsystems:
    // ramfs, nvme, drivers/gpu, drivers/net, drivers/audio,
    // fs/fat32. Pattern documented in
    // `wiki/security/Kernel-Modularization.md`.

    // Init-call registry self-test (plan A1). Exercises register +
    // RunPhase + bad-argument + failing-callback paths against the
    // fixed-size table in `core/init.cpp`. The infrastructure is
    // landed; migration of `kernel_main`'s imperative call list to
    // the registry is deferred (see plan A1 follow-up).
    DUETOS_BOOT_SELFTEST(duetos::core::InitSelfTest());

    // UBSAN klog runtime (plan D5). The kernel is not currently
    // compiled with `-fsanitize=undefined`, so none of the
    // `__ubsan_handle_*` symbols are reachable from real code at
    // boot — the self-test invokes the report path directly to
    // confirm the runtime is linked in. Day a future debug preset
    // turns the compile flag on, the symbols are already here.
    DUETOS_BOOT_SELFTEST(duetos::diag::UbsanSelfTest());

    // SyscallGateSelfTest moved to AFTER PerCpuInitBsp — its
    // denial path calls RecordSandboxDenial → CurrentTask() →
    // CurrentCpu(), which reads GSBASE. Running it before the
    // BSP per-CPU struct is installed reads whatever GSBASE the
    // firmware left behind: zero / harmless under OVMF, real-
    // mode IVT under SeaBIOS (the BSP shadow page contains
    // 0xf000:ffff IVT entries that look like non-null pointers,
    // pass the null-check in RecordSandboxDenial, and #GP-fault
    // when the synthetic Task* is dereferenced for ->process).
    // The self-test now runs once GSBASE has been programmed and
    // current_task is the well-defined nullptr from the constinit
    // PerCpu literal.

    if (has_boot_layout)
    {
        SerialWrite("[boot] Parsing UEFI-synthesized Multiboot2 memory map.\n");
        FrameAllocatorInit(mb_info_phys, &boot_layout);
    }
    else
    {
        SerialWrite("[boot] Parsing Multiboot2 memory map.\n");
        FrameAllocatorInit(mb_info_phys);
    }

    SerialWrite("  total frames : ");
    SerialWriteHex(TotalFrames());
    SerialWrite("\n");
    if (InstalledFrames() > TotalFrames())
    {
        SerialWrite("  installed    : ");
        SerialWriteHex(InstalledFrames());
        SerialWrite(" (RAM above 1 GiB joins once paging is up)\n");
    }
    SerialWrite("  free frames  : ");
    SerialWriteHex(FreeFramesCount());
    SerialWrite("\n");
}

duetos::uptr BootResolvedMultibootInfo()
{
    return g_resolved_mb_info_phys;
}


void BootBringupMemPaging()
{
    using namespace duetos::arch;
    using namespace duetos::mm;

    // Phase::PhysMem (plan A1-followup, continued migration). The
    // FrameAllocator's init has inter-dependencies with the
    // multiboot parse above, so it stays imperative — the
    // VERIFICATION step (`FrameAllocatorSelfTest`) is the part
    // that fits cleanly into the registry. Same pattern follows
    // for Heap below: init imperative, self-test through
    // RunPhase. As more subsystems gain init() functions whose
    // ordering is verifiable through phase membership alone, the
    // imperative tail shrinks.
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::PhysMem, "frame-allocator-selftest",
                                              []()
                                              {
                                                  FrameAllocatorSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Robustness — frame allocator OOM injection hook used by
        // the loader unwind self-tests below.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::PhysMem, "frame-oom-injection-selftest",
                                              []()
                                              {
                                                  duetos::mm::FrameAllocatorOomInjectionSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // mm/zone scaffold (plan C1) — additive layer over the
        // global frame allocator; v0 forwards every zone request
        // to the same pool.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::PhysMem, "zone-selftest",
                                              []()
                                              {
                                                  ZoneSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // mm/dma — DMA-coherent buffer allocation. Sits on top of
        // the per-zone contiguous-frame allocator; the first real
        // consumers are the iwlwifi TFD/RBD rings + (when they
        // land) AHCI + Intel HDA CORB. See `dma-coherent-v0.md`.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::PhysMem, "dma-selftest",
                                              []()
                                              {
                                                  DmaSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::PhysMem), "boot", "RunPhase PhysMem");

    SerialWrite("[boot] Bringing up kernel heap.\n");
    KernelHeapInit();
    // Walk _init_array AFTER the heap is online (any constructor
    // that needs to allocate is now safe). v0 entry count is
    // typically 0 — kernel TUs use `constinit` — but invoking
    // the table closes the "silent partial-init" gap A1-followup
    // identified.
    duetos::core::RunInitArray();
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Heap, "kernel-heap-selftest",
                                              []()
                                              {
                                                  KernelHeapSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Heap, "resource-domain-selftest",
                                              []()
                                              {
                                                  if (!duetos::core::ResourceDomainSelfTest())
                                                  {
                                                      duetos::core::Panic("core/resource-domain",
                                                                          "resource-domain selftest failed");
                                                  }
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Heap, "process-handle-lifetime-selftest",
                                              []()
                                              {
                                                  duetos::core::ProcessHandleLifetimeSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Heap, "job-handle-lifetime-selftest",
                                              []()
                                              {
                                                  duetos::subsystems::win32::JobHandleLifetimeSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Heap, "job-owner-exit-selftest",
                                              []()
                                              {
                                                  duetos::subsystems::win32::JobOwnerExitSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // IocpSelfTest moved to Phase::Sched — alongside the
        // other IPC primitives that use `sched::Mutex` /
        // `sched::Condvar`. IocpTryPost / IocpTryPop / IocpWait
        // serialise through the embedded mutex (blocking-wait
        // support, plan IOCP-followup); the scheduler must be
        // online for those calls to deadlock-detect correctly.
        // The IocpCreate -> KMalloc half is still valid here
        // (heap is up at Phase::Sched too), so the test runs end
        // to end at the later phase.
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Heap), "boot", "RunPhase Heap");

    KLOG_METRICS("boot", "after-kernel-heap");

    SerialWrite("[boot] Bringing up paging.\n");
    PagingInit();
    PagingMapHighMemory();
    SerialWrite("  total frames : ");
    SerialWriteHex(TotalFrames());
    SerialWrite(" with high memory\n");
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Paging, "paging-selftest",
                                              []()
                                              {
                                                  PagingSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Paging), "boot", "RunPhase Paging");

    // Kernel-stack guard-paged arena — runs here because it needs
    // the managed paging API (PagingInit) for MapPage / UnmapPage
    // but must be online before any SchedCreate call uses it.
    DUETOS_BOOT_SELFTEST(duetos::mm::KernelStackSelfTest());
    // Hardware-poison frame blacklist round-trip. No machine-check
    // is fired during the test — it exercises the list mutation
    // and lookup paths with synthetic PFNs and restores live state.
    DUETOS_BOOT_SELFTEST(duetos::mm::PoisonFrameSelfTest());
    // Guard-page poison allocator — sibling of KMalloc that
    // dedicates 3 pages of VA per allocation ([guard][data][guard])
    // so overruns and use-after-free trap at the write site
    // instead of corrupting random neighbours. MUST run before
    // any AddressSpaceCreate — the PML4[384] entry the region
    // lives under is propagated into every per-process AS at
    // AS-create time, so a late init would leave existing
    // address spaces blind to the region.
    //
    // The self-test is "init-with-validation" rather than a pure
    // test: it exercises the alloc/free round-trip AND it's the
    // first call that walks the new PML4 entry into existence,
    // so it doubles as the trigger that pulls in the PDPT/PD/PT
    // for the region's first slot. Runs unconditionally (same
    // policy as RegistrySelfTest, the canonical
    // init-with-validation example).
    duetos::mm::PoisonAllocInit();
    duetos::mm::PoisonAllocSelfTest();

    // SMBIOS — firmware inventory (BIOS, system, baseboard, chassis,
    // CPU, per-DIMM memory devices).
    //
    // MUST run here, not in BootBringupEarly where it used to sit. Both
    // of its entry-point discovery paths have prerequisites that early
    // slot did not satisfy:
    //   - the EFI Configuration Table lookup needs the Multiboot2
    //     snapshot, which FrameAllocatorInit only captures above, and
    //     needs MapMmio, which needs PagingInit;
    //   - even the legacy 0xF0000 scan calls PhysToVirt, so it wants the
    //     direct map live — its own header comment claimed it ran "after
    //     PagingInit" while the call site actually preceded it.
    // Running early meant the EFI path could never fire, so every UEFI
    // boot (which is the default under tools/qemu/run.sh) logged
    // "no SMBIOS entry point" and the data looked absent rather than
    // merely unreachable.
    SerialWrite("[boot] Probing SMBIOS.\n");
    duetos::arch::SmbiosInit();
    // Kernel-image W^X / DEP — split the 2 MiB PS direct map covering
    // the kernel image into 4 KiB pages, then apply per-section flags:
    //   .text  → R + X   (writes to .text now #PF)
    //   .rodata → R      (writes or execution from .rodata now #PF)
    //   .data/.bss → R + W (execution from .data/.bss now #PF)
    //
    // MUST run AFTER PagingInit adopted the boot PML4 + enabled
    // EFER.NXE, and BEFORE anything else needs .rodata strings. No
    // subsystem below this point should be writing to .text; if any
    // of them does, the fault will fire here at boot rather than
    // corrupt code silently later.
    ProtectKernelImage();

    // Arm the boot-stack guard page now that the kernel image is at its
    // final 4 KiB-granular protection. From here on, any overflow below
    // stack_bottom (e.g. the deep TLS->x509->ASN.1->RSA/EC self-test tower
    // that runs later on this same boot stack) faults at the guard with a
    // named "boot stack overflow" panic instead of silently scribbling low
    // RAM and producing a wild ret. Mirrors the per-slot guard the heap
    // kstack arena already carries.
    InstallBootStackGuard();

    // Breakpoint subsystem (int3 + DR0..DR3). Must run AFTER
    // ProtectKernelImage so we know .text is at its final 4 KiB-
    // granular protection and SetPteFlags4K can flip the W bit
    // for a BP install. Runs BEFORE SMP bring-up so the single-
    // CPU invariant the BP installer asserts is still true.
    duetos::debug::BpInit();
    // Skip under an external debugger host: BpSelfTest plants a real int3
    // and arms a DR slot, which the host owns — it would intercept the
    // #BP/#DB and corrupt the test (or wedge the boot).
    if (!duetos::core::DebugStubAttached() && !duetos::debug::BpSelfTest())
    {
        SerialWrite("[boot] WARN: breakpoint self-test failed — see serial log\n");
    }
    // Named hardware-watchpoint wrapper — exercises the on-hit
    // dispatch + counter + remove path on a stack-local. Uses one
    // DR slot transiently and releases it before returning. See
    // kernel/debug/watch.h for the public API and `bp watch …`
    // for the operator-facing surface.
    if constexpr (duetos::core::kBootSelfTests)
    {
        // WatchSelfTest arms a hardware watchpoint (DR slot) -> #DB, which
        // the host debugger owns; skip it under the stub.
        if (!duetos::core::DebugStubAttached() && !duetos::debug::WatchSelfTest())
        {
            SerialWrite("[boot] WARN: watchpoint self-test failed — see serial log\n");
        }
        // Software-tripwire counterpart to Watch — exercises CRC32
        // baseline / scribble-detect / refresh / remove on a stack-
        // local buffer. No hardware DR slots involved; the table is
        // pure .bss. See kernel/debug/tripwire.h.
        if (!duetos::debug::TripwireSelfTest())
        {
            SerialWrite("[boot] WARN: tripwire self-test failed — see serial log\n");
        }
        // Kernel hot-patch — exercises the 5-byte JMP-rel32 overlay
        // over the `patchable_function_entry` NOP, end-to-end on
        // an in-TU target + replacement. Runs here (after
        // ProtectKernelImage, before SMP bring-up) so the .text
        // is 4 KiB-mapped and the single-CPU patch-window contract
        // holds trivially. See kernel/debug/hot_patch.h.
        if (!duetos::debug::HotPatchSelfTest())
        {
            SerialWrite("[boot] WARN: hot-patch self-test failed — see serial log\n");
        }
        DUETOS_BOOT_SELFTEST(duetos::core::livepatch::KcfiLivePatchSelfTest());
        DUETOS_BOOT_SELFTEST(duetos::core::livepatch::LivepatchElfSelfTest());
        DUETOS_BOOT_SELFTEST(duetos::core::CheckpointLivepatchSyscallSelfTest());
    }

#ifdef DUETOS_GDB_DEMO
    // Deliberate int3 so the AI / dev can exercise the full
    // attach + inspect + continue cycle without staging a real
    // crash. Fires HERE (after BpInit) so GDB's Z0 packets can
    // round-trip through debug::BpInstallSoftware → PokeByte →
    // SetPteFlags4K — every layer is now online. The stop loop
    // blocks until GDB attaches AND issues `c` / `D` / `k`.
    // Build with -DDUETOS_GDB_DEMO=ON to enable.
    SerialWrite("[gdb-demo] firing int3 — kernel pauses until GDB attaches + continues\n");
    asm volatile("int3");
    SerialWrite("[gdb-demo] resumed from GDB int3 — kernel_main continues\n");
#endif
    // Static probes — KBP_PROBE(...) call sites sprinkled across
    // the kernel. Rare+useful events (panic, sandbox denial,
    // Win32 stub miss, kernel #PF) are armed-log by default so
    // the first boot shows activity without any arming.
    duetos::debug::ProbeInit();

    // Fix journal — observe-and-record gap detector. Recorders
    // must be live BEFORE the syscall surface starts taking real
    // calls so an unknown syscall on the first ring3 spawn lands
    // a record. Init zeroes the .bss ring and resets stats; the
    // selftest synthesizes one record per detector kind and
    // verifies dedup + mark-done. Per Design-Decision #016 this
    // is observe-only; nothing in the journal mutates kernel
    // state.
    duetos::diag::FixJournalInit();
    DUETOS_BOOT_SELFTEST(duetos::diag::FixJournalSelfTest());

    // KPath — code path execution ledger. Sits next to the fix
    // journal because both observe-record runtime behaviour and
    // share the FAT32 sink pattern. Init runs after FixJournalInit
    // so KPath's selftest (which fires probes through ProbeFire)
    // doesn't trip a fix-journal call before its ring is live.
    duetos::diag::KPathInit();
    DUETOS_BOOT_SELFTEST(duetos::diag::KPathSelfTest());
}


// Kernel-services bring-up: VFS/ramfs, ACPI + AML namespace,
// APIC/IOAPIC/HPET, clocksource/timekeeper/tick, RTC + wall
// clock, per-CPU BSP + topology, LBR, syscall-cap gate,
// Linux-ABI syscall MSRs, sync-primitive + lockdep self-tests,
// periodic timer + NMI watchdog, scheduler init + idle/reaper,
// and the IPC/KObject/Win32/Linux-fd/soft-lockup self-tests.
// Pure code motion out of kernel_main: the block crosses no
// kernel_main locals beyond the boot cmdline string and the
// Multiboot2 info pointer (init-wedge-panic parse + AcpiInit);
// every other effect lands on global/subsystem state.
void BootBringupKernelServices(const char* cmdline, duetos::uptr multiboot_info)
{
    using namespace duetos::arch;
    using namespace duetos::mm;

    // Decide once whether the expensive crypto/TLS self-tests run this
    // boot (see g_expensive_selftests). Done here — before the crypto
    // cluster in BootBringupDevices, which has no cmdline of its own.
    g_expensive_selftests = CmdlineEnablesExpensiveSelfTests(cmdline);
    g_uefi_read_vars = CmdlineContains(cmdline, "uefi-getvar");
    g_xhci_restart_selftest = CmdlineContains(cmdline, "xhci-restart-selftest");

    // P-state control unlock. Off by default: without this token no
    // code path in the kernel can write IA32_PERF_CTL / IA32_HWP_REQUEST
    // / MSR_PSTATE_CTL, and the shell's `cpufreq set` refuses. With it,
    // a kCapPowerTune holder may select an operating point inside the
    // window the part itself advertises. Never voltage, never a guest.
    if (CmdlineContains(cmdline, "cpufreq=tune"))
        duetos::arch::CpuFreqTuneEnable();
    // A switch of its own: let HWP / CPPC pick the frequency and set only the
    // energy preference. Applied by the environment monitor, on every CPU.
    if (CmdlineContains(cmdline, "cpufreq=auto"))
        duetos::arch::CpuFreqAutoEnable();

    // `idle=c1`: every CPU keeps the shallow idle state and interrupt wakes.
    if (CmdlineContains(cmdline, "idle=c1"))
        duetos::sched::IdleForceC1();

    // Owned-write chokepoint enforcement opt-in. Default Off; an operator
    // can soak the registry coverage (`ownedwrite=advisory`, logs writes
    // outside any owned region) or enforce it (`ownedwrite=deny`, refuses
    // them). Set here, before device bringup registers the owned regions
    // at create/adopt time.
    if (CmdlineContains(cmdline, "ownedwrite=deny"))
        duetos::drivers::storage::BlockOwnedWriteSetMode(duetos::drivers::storage::WriteGuardMode::Deny);
    else if (CmdlineContains(cmdline, "ownedwrite=advisory"))
        duetos::drivers::storage::BlockOwnedWriteSetMode(duetos::drivers::storage::WriteGuardMode::Advisory);
    SerialWrite(g_expensive_selftests
                    ? "[boot] expensive self-tests ENABLED (selftests=full)\n"
                    : "[boot] expensive self-tests skipped (default; pass selftests=full to run heavy crypto/TLS)\n");

    // Phase::Vfs — ramfs init imperative (it lays down the v0 root
    // hierarchy + seed files); VFS self-test routes through the
    // registry. (A1-followup, 2026-04-28.)
    duetos::diag::BootStepMark("ramfs-vfs");
    SerialWrite("[boot] Seeding ramfs + VFS self-test.\n");
    duetos::fs::RamfsInit();
    // Frame-backed writable RAM volume. Heap + frame allocator are
    // online by here; parses ramfs-mib= from the cmdline and builds
    // the /run, /run/lock, /tmp directory skeleton.
    duetos::fs::RamVolInit(multiboot_info);
    // Flush the early-boot sealed auth database (created in BootBringupDesktop
    // before RamVol was ready) onto writable RamVol at `/system/secrets/auth.duet`.
    (void)duetos::core::AuthSavePersisted();
    // Make the volume reachable from the path namespace at /run and /tmp so
    // the shell, file_route, and Linux/Win32 apps have a writable hierarchical
    // RAM tier (64 MiB quota). Mount-failure is non-fatal: the direct
    // fs::RamVol* API still works, only path-based access is unavailable.
    (void)duetos::fs::VfsMount("/run", duetos::fs::FsType::RamVol, 0);
    (void)duetos::fs::VfsMount("/tmp", duetos::fs::FsType::RamVol, 0);
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Vfs, "vfs-selftest",
                                              []()
                                              {
                                                  duetos::fs::VfsSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Vfs, "vfs-mount-selftest",
                                              []()
                                              {
                                                  duetos::fs::VfsMountSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Vfs), "boot", "RunPhase Vfs");

    // Register personality FS-watch sinks with the kernel-owned pub/sub
    // registry before any FS mutation or userland smoke runs. Both calls
    // are idempotent and require zero heap allocation.
    duetos::subsystems::linux::internal::InotifyFsWatchInit();
    duetos::subsystems::win32::Win32DirNotifyInit();

    duetos::diag::BootStepMark("acpi");
    SerialWrite("[boot] Parsing ACPI tables.\n");
    duetos::acpi::AcpiInit(multiboot_info);
    DUETOS_BOOT_SELFTEST(duetos::acpi::AcpiUnderflowSelfTest());

    // SRAT memory-affinity records are now parsed (AcpiInit ->
    // SratInit). Hand them to the frame allocator so subsequent
    // AllocateFrame calls bias toward the calling CPU's local
    // node. UMA boots (no SRAT) leave the per-node table empty
    // and the global linear-scan path stays the only path.
    duetos::mm::FrameAllocatorBuildNumaRanges();
    DUETOS_BOOT_SELFTEST(duetos::mm::FrameAllocatorNumaSelfTest());
    duetos::diag::BootStepMark("aml-iommu");
    SerialWrite("[boot] Building AML namespace from DSDT/SSDT.\n");
    duetos::acpi::AmlNamespaceBuild();
    {
        auto aml_init = []() -> duetos::core::Result<void>
        {
            duetos::acpi::AmlNamespaceBuild();
            return {};
        };
        auto aml_teardown = []() -> duetos::core::Result<void> { return duetos::acpi::AmlNamespaceShutdown(); };
        duetos::security::RegisterDriverDomain("acpi/aml", aml_init, aml_teardown);
    }
    DUETOS_BOOT_SELFTEST(duetos::acpi::AmlEvalSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::acpi::AmlRegionSelfTest());
    duetos::acpi::AcpiEcInit();
    DUETOS_BOOT_SELFTEST(duetos::acpi::AcpiEcSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::acpi::AcpiPowerSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::acpi::AcpiSleepPrepSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::arch::AcpiWakeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::acpi::AcpiMadtX2ApicSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::acpi::slit::SlitSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::acpi::AcpiSciSelfTest());

    // VT-d DMAR discovery + parse. Reads the ACPI DMAR table (when
    // firmware advertises one) and surfaces the IOMMU register
    // bases + reserved-memory regions for the next IOMMU slice to
    // consume. No behavioural effect today — just data surfacing.
    // Absent on QEMU-default + VirtualBox; firmware-present on
    // most real Intel laptops/desktops + QEMU with
    // `-device intel-iommu`.
    duetos::drivers::iommu::DmarInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::DmarSelfTest());

    // VT-d register MMIO map + capability decode (read-only). No
    // control bits written; no translation enabled. Surfaces what
    // each IOMMU supports so slice 27c can program page tables +
    // enable translation without re-decoding. No-op when
    // DmarPresent()=false (QEMU-default / VirtualBox).
    duetos::drivers::iommu::VtdInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::VtdSelfTest());

    // AMD-Vi IVRS discovery + parse. Mirror of DmarInit for AMD
    // platforms. No-op (table absent) on Intel boxes; surfaces
    // IVHD/IVMD blocks on AMD boxes for the (future) AMD-Vi
    // register / page-table slices to consume. No write of any
    // IOMMU register here either.
    duetos::drivers::iommu::IvrsInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::IvrsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::AmdViSelfTest());

    // TPM 2.0 over the FIFO/TIS window. Sits here because it needs
    // ACPI (to learn whether the platform is FIFO or CRB) and MMIO,
    // but nothing else — it polls with TSC-bounded waits, so it does
    // not need the timer or the scheduler. Absent on most of the test
    // fleet, in which case it prints present=no and gets out of the
    // way. DuetOS implements the SEALING half of TPM only; see
    // kernel/drivers/tpm/tpm_wire.h for what is deliberately refused.
    duetos::drivers::tpm::TpmInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::tpm::TpmSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::tpm::crb::TpmCrbSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::tpm::crb::TpmCrbFdeSelfTest());

    // Measured boot as a LOCAL tripwire: extend PCR 8/9 with what
    // actually booted, fold PCR 0..9 into one digest, and compare it
    // against a baseline the operator pinned on the command line.
    // Detection only — nothing here signs a PCR set or sends one
    // anywhere, and a mismatch warns rather than refusing to boot.
    duetos::drivers::tpm::TpmMeasureBoot(cmdline);
    DUETOS_BOOT_SELFTEST(duetos::drivers::tpm::TpmMeasureSelfTest());

    // VT-d identity-passthrough page tables. Prepare tables unconditionally
    // via IommuInit() whenever hardware advertises VT-d so builds with
    // DUETOS_BOOT_SELFTESTS=OFF (Release/LTO) still initialize VtdPagingInit
    // before IommuEnableAtBoot() runs. The self-test below exercises the
    // in-memory walk regardless of hardware presence.
    switch (duetos::core::BootIommuPolicy())
    {
    case duetos::core::BootIommuMode::Off:
        duetos::drivers::iommu::IommuSetPolicyMode(duetos::drivers::iommu::IommuPolicyMode::Off);
        break;
    case duetos::core::BootIommuMode::Passthrough:
        duetos::drivers::iommu::IommuSetPolicyMode(duetos::drivers::iommu::IommuPolicyMode::Passthrough);
        break;
    case duetos::core::BootIommuMode::Strict:
        duetos::drivers::iommu::IommuSetPolicyMode(duetos::drivers::iommu::IommuPolicyMode::Strict);
        break;
    case duetos::core::BootIommuMode::Default:
        break;
    }
    duetos::drivers::iommu::IommuSetIntrRemapRequested(duetos::core::BootIommuIntremapRequested());
    if (duetos::drivers::video::FramebufferAvailable())
    {
        const auto fb_info = duetos::drivers::video::FramebufferGet();
        if (fb_info.phys != 0ULL && fb_info.pitch != 0U && fb_info.height != 0U)
        {
            const duetos::u64 fb_bytes = static_cast<duetos::u64>(fb_info.pitch) * fb_info.height;
            (void)duetos::drivers::iommu::IommuRegisterCriticalUnityRegion(fb_info.phys, fb_bytes, "uefi-gop-fb");
        }
    }

    duetos::drivers::iommu::IommuInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::vtd_paging::VtdPagingSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::VtdFaultSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::iommu::VtdFaultIrqSelfTest());

    // Vendor-neutral IOMMU enable. Routes through
    // drivers/iommu/iommu.cpp which picks Intel vs AMD based on
    // what IommuInit discovered. Gated by DUETOS_IOMMU_ENABLE
    // (build flag). When DUETOS_IOMMU_REQUIRE is also set, a
    // failed enable panics — the deployment-safety gate that lets
    // release builds refuse to run without IOMMU protection.
    // `iommu=off` on the kernel cmdline is the boot-time escape hatch:
    // if VT-d enforcement is suspected in a real-hardware regression, an
    // operator disables it without rebuilding.
    if (duetos::core::BootIommuEnableSkipped(cmdline))
    {
        SerialWrite("[boot] IOMMU enable skipped — iommu=off on cmdline\n");
    }
    else if (!duetos::drivers::iommu::IommuApplyFirmwareTableVerdict(
                  duetos::drivers::iommu::IommuRequireEffective(), duetos::drivers::iommu::DmarTableRejected(),
                  duetos::drivers::iommu::IvrsTableRejected(), duetos::drivers::iommu::IommuTableMaybeHidden())
                  .has_value())
    {
        duetos::core::Panic("boot/iommu", "DUETOS_IOMMU_REQUIRE set but the DMAR/IVRS table is unusable or unreadable");
    }
    else if (duetos::drivers::iommu::IommuEnableEffective())
    {
        auto r = duetos::drivers::iommu::IommuEnableAtBoot();
        if (!r.has_value())
        {
            if (duetos::drivers::iommu::IommuRequireEffective())
            {
                duetos::core::Panic("boot/iommu", "DUETOS_IOMMU_REQUIRE set but IommuEnableAtBoot failed");
            }
            SerialWrite("[boot] IOMMU enable returned error — translation remains off\n");
        }
    }
    // DP-20: fault lines name the driver that attached the faulting device,
    // and only a Strict boot with translation on hands drivers isolated
    // per-device domains (every other configuration keeps mm/dma pure
    // bookkeeping, identical to the pre-IOMMU allocator).
    duetos::drivers::iommu::IommuSetFaultTagResolver(&duetos::mm::DmaDeviceNoteFault);
    if (const auto* dma_ops = duetos::drivers::iommu::IommuDmaOps(); dma_ops != nullptr)
    {
        duetos::mm::DmaSetIommuOps(dma_ops);
        SerialWrite("[boot] DMA layer: per-device IOMMU domains active (strict)\n");
    }

    duetos::diag::BootStepMark("interrupt-controllers");
    SerialWrite("[boot] Disabling 8259 PIC.\n");
    PicDisable();

    // Phase::Apic — LAPIC + IOAPIC + HPET init are imperative (each
    // depends on the previous), but HPET's self-test fits the
    // registry shape cleanly. (A1-followup, 2026-04-28.)
    SerialWrite("[boot] Bringing up LAPIC.\n");
    LapicInit();

    SerialWrite("[boot] Bringing up IOAPIC.\n");
    IoApicInit();

    // AMD-Vi event-log MSI: needs the BSP APIC id and the IRQ vector pool.
    // Faults are captured at IRQ time instead of waiting for the heartbeat
    // poll, which stays the fallback (and the reporter). Silent when no AMD
    // unit is enabled.
    (void)duetos::drivers::iommu::AmdViArmEventIrq();

    SerialWrite("[boot] Bringing up HPET (if present).\n");
    HpetInit();
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Apic, "hpet-selftest",
                                              []()
                                              {
                                                  HpetSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Apic), "boot", "RunPhase Apic");

    // Phase::Time — clocksource registry, timekeeper init + self-tests.
    // The init body still runs imperatively (it samples HPET at
    // calibration time + registers TSC if available); self-tests
    // route through the registry. (A1-followup, 2026-04-28.)
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Time, "clocksource-selftest",
                                              []()
                                              {
                                                  duetos::time::ClocksourceSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    duetos::time::TimekeeperInit();
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Time, "timekeeper-selftest",
                                              []()
                                              {
                                                  duetos::time::TimekeeperSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Portable scheduler-tick wrapper (plan A2-followup) —
        // additive façade over arch::TimerTicks; consumers migrate
        // off the arch-specific call as the time/ directory grows.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Time, "tick-selftest",
                                              []()
                                              {
                                                  duetos::time::TickSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Time), "boot", "RunPhase Time");

    // Sample the CMOS RTC once at boot so the wall-clock time
    // is visible in the boot log. A future slice wires this
    // into the VFS stat path + Win32 GetSystemTimeAsFileTime.
    {
        duetos::arch::RtcTime t = {};
        duetos::arch::RtcRead(&t);
        SerialWrite("[rtc] wall clock ");
        SerialWriteHex(t.year);
        SerialWrite("-");
        SerialWriteHex(t.month);
        SerialWrite("-");
        SerialWriteHex(t.day);
        SerialWrite(" ");
        SerialWriteHex(t.hour);
        SerialWrite(":");
        SerialWriteHex(t.minute);
        SerialWrite(":");
        SerialWriteHex(t.second);
        SerialWrite(" (UTC)\n");
    }

    // Anchor klog's wall-clock prefix to the RTC reading we just
    // took. After this call, `klog::SetLogWallClock(true)` will
    // surface a `[YYYY-MM-DDTHH:MM:SSZ]` prefix on every log line.
    // Defaults to OFF so existing log scanners are not surprised;
    // shell `klog wallclock on` and the boot-config knob can flip
    // it.
    duetos::core::WallClockInit();

    // CMOS is a 128-byte nvram that survives power-off; firmware
    // stashes BIOS setup + POST diagnostic codes + (on some
    // laptops) battery / thermal hints here. Dump it once at boot
    // for observability — the hex grid is enough for a reader to
    // cross-reference against vendor docs. Trace only: the firmware's
    // settings do not belong in every release serial log.
    if (duetos::core::SerialTraceEnabled())
    {
        duetos::arch::CmosDump();
    }

    SerialWrite("[boot] Installing BSP per-CPU struct.\n");
    duetos::cpu::PerCpuInitBsp();

    // CPU hotplug state machine — Linux-style ordered bring-up
    // chain. The BSP is already initialised by this point (we are
    // currently EXECUTING on it), so the framework's
    // `CpuhpMarkOnline(0)` short-circuits BSP to Online without
    // walking the chain. AP bring-up in SmpStartAps below routes
    // through `CpuhpBringUp(cpu_id)` via the registered STARTING
    // band states. The self-test exercises the rollback path
    // against toy states in the unreserved 700+ band.
    duetos::cpu::CpuhpMarkOnline(0);
    duetos::cpu::CpuhpSelfTest();
    SerialWrite("[cpuhp] state-machine ready\n");

    // Drive any future Phase::PerCpuBsp registrants. No callers
    // yet, but the phase slot exists so the registry stays the
    // single contract for "per-CPU BSP init."
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::PerCpuBsp), "boot", "RunPhase PerCpuBsp");

    // Decode BSP CPUID 0x1F/0x0B + SRAT row into the per-CPU
    // topology table. AP rows are filled later by each AP's CPUHP
    // topology step before it publishes the exact attempt ready token.
    // The BSP's generation-safe WaitForApReady poll in SmpStartAps is
    // the rendezvous; only a ready AP is published online and granted
    // scheduler admission. Cluster assignment runs after SmpStartAps.
    duetos::cpu::TopologyInitBsp();

    // Single-instruction per-CPU access self-test. Validates the
    // `arch::ThisCpu*` macro suite (movq / incq / addq via the GS
    // segment override) against `cpu::CurrentCpu()->field`. Cheap
    // (~thousand single-instruction increments) and IRQ-off, so
    // safe to run inline here right after the BSP slot is live.
    duetos::arch::ThisCpuOpsSelfTest();

    // Preempt-off (IRQs-on) critical-section self-test. Validates
    // the `cpu::CriticalEnter` / `CriticalExit` round-trip,
    // nesting, RAII guard, and the deferred-preempt drain — all
    // before any in-kernel client of the primitive has a chance to
    // exercise it. Runs unconditionally (same policy as
    // PoisonAllocSelfTest / ThisCpuOpsSelfTest above): the
    // primitive will be used in release builds, so it must be
    // validated in release boot too. Cheap (~10 atomic ops + 1
    // Schedule()), and runs after PerCpuInitBsp so critnest /
    // deferred_preempt slots are live.
    duetos::cpu::CriticalSelfTest();
    DUETOS_BOOT_SELFTEST(duetos::arch::KernelSimdSelfTest());

    // Architectural LBR — start the per-CPU branch trace ring as
    // early as practical so a panic during late init still has
    // useful records to dump. No-op + serial line on CPUs that
    // don't advertise the feature (TCG QEMU, pre-Goldmont-Plus
    // Intel, AMD).
    duetos::arch::LbrInitBsp();

    // Centralised syscall capability gate (plan A4). Walks every
    // row of `kSyscallCapTable` against synthetic empty / trusted
    // processes; asserts empty fails, trusted passes, and that
    // the unknown-syscall path is a no-op. The dispatcher itself
    // already calls SyscallGate before each handler — this just
    // verifies the table + lookup + denial path before any user
    // code reaches the int 0x80 boundary. Runs AFTER PerCpuInitBsp
    // so the denial path's CurrentTask() reads a programmed GSBASE.
    duetos::core::SyscallGateSelfTest();

    // Cap-gate audit: validates the trace-hook counters + sample
    // path. Cheap (three synthetic events) and the audit is what
    // a release operator looks at to confirm the cap-gate is
    // actually firing in production. Runs only when boot
    // self-tests are on (debug + audit-flavored release).
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::security::CapAuditSelfTest();
    }

    SerialWrite("[boot] Programming Linux-ABI syscall MSRs.\n");
    duetos::subsystems::linux::SyscallInit();

    // Re-capture the runtime-checker baseline now that all of the
    // syscall MSRs (LSTAR/STAR/CSTAR/SYSENTER) are programmed.
    // The first RuntimeCheckerInit (early in driver-domain bring-up)
    // ran BEFORE the Linux SyscallInit above, so its baseline saw
    // LSTAR=0. Every later RuntimeCheckerScan would then compare a
    // live non-zero LSTAR against the stale-zero baseline and
    // report `HealthIssue::SyscallMsrHijacked` — a false rootkit
    // signal that escalated `blockguard -> Deny` and failed the
    // boot-smoke FORBIDDEN guard. Teardown clears the captured
    // gate; Init re-reads every g_baseline_* MSR/register against
    // the now-final values.
    duetos::core::RuntimeCheckerTeardown();
    duetos::core::RuntimeCheckerInit();

    DUETOS_BOOT_SELFTEST(duetos::sync::SpinLockSelfTest());

    // Seqlock (plan B1.3). Sequence-counter primitive for
    // read-mostly hot data (timekeeper, per-CPU stat counters).
    // Only the writer side touches the inner SpinLock, so the
    // self-test runs immediately after `SpinLockSelfTest` — every
    // dependency is in place. Contention paths (multi-CPU
    // writer/reader race) only fire under SMP and are deferred
    // to a follow-up self-test once AP bringup lands.
    DUETOS_BOOT_SELFTEST(duetos::sync::SeqLockSelfTest());

    // Lockdep-lite (plan D1 infra). Validates that the
    // edge-graph + held-stack + cycle detection works in
    // isolation. SpinLock acquire/release paths now call into
    // the lockdep hooks (D1-followup); untagged locks pay one
    // compare-and-skip per call. Mutex / RwLock instrumentation
    // is still deferred. Runs early because it has no
    // dependencies past arch::Cli/Sti.
    DUETOS_BOOT_SELFTEST(duetos::sync::LockdepSelfTest());
    // Kind taxonomy + LOCKDEP_ASSERT_HELD coverage. Runs in the
    // same window as the base self-test because the cross-kind
    // rule lives in the same `LockdepBeforeAcquire` path and has
    // the same dependencies (arch::Cli/Sti only).
    DUETOS_BOOT_SELFTEST(duetos::sync::LockdepKindClassSelfTest());
    // Name the canonical hot global locks (sched / kobject /
    // kstack / pci-config / breakpoints) so any inversion
    // detected post-self-test prints readable names instead of
    // raw class IDs. Idempotent; called after the self-test so
    // self-test scratch names don't get clobbered by names that
    // need to be live for the rest of boot. This pass also lays
    // down each class's kind tag (Spin / Sleep) so the cross-kind
    // rule has live data going into the rest of the kernel boot.
    duetos::sync::LockdepRegisterCanonicalClasses();

    duetos::diag::BootStepMark("timers");
    SerialWrite("[boot] Bringing up periodic timer.\n");
    duetos::time::TimerInit();

    // TimekeeperInit found no TSC rate on a box with no HPET and no PM timer:
    // adopt the rate the timer bring-up just measured (PIT ch2 / PM / HPET),
    // so MonotonicNs() stops reading 0. No-op when a clocksource exists.
    {
        const duetos::arch::TimerCalibrationResult& cal = duetos::arch::TimerCalibrationGet();
        const bool sel_measured = duetos::arch::TimerCalibSourceIsMeasured(cal.tsc_source);
        const u64 adopt_hz = sel_measured ? cal.tsc_hz : cal.measured_tsc_hz;
        if (duetos::time::TimekeeperAdoptLateTscRate(adopt_hz, adopt_hz != 0ULL))
        {
            if constexpr (duetos::core::kBootSelfTests)
            {
                duetos::time::TimekeeperSelfTest();
            }
        }
    }

    // Arm the NMI watchdog as soon as the timer IRQ is firing so
    // any subsequent driver-bring-up wedge (xHCI reset wait, audio
    // controller hang, stuck MMIO poll, IRQ-disabled spinlock
    // deadlock) panics with a useful trap frame instead of leaving
    // the box silently halted. The watchdog uses a perfmon
    // overflow that delivers as NMI, so even an IRQ-masked spinlock
    // wedge wakes the panic path. Silently no-ops if the CPU
    // doesn't advertise architectural perfmon (typical on QEMU
    // TCG without `-cpu max`) — the init-wedge watchdog in
    // arch/timer.cpp then takes over as the timer-IRQ-based
    // fallback. Previously this was deferred to the very end of
    // boot, which meant a hang in any earlier driver had no
    // hardware-level detector at all.
    duetos::arch::NmiWatchdogInit();

    // init-wedge-panic=<N>: turn the init-wedge watchdog from
    // warn-only into a hard panic after N silent-heartbeats. The
    // cmdline value is a small decimal; conservative parse —
    // multi-digit accepted, single-digit common. 0 / missing keeps
    // the default warn-only behaviour. Useful for CI and stress
    // runs where a wedge must surface as a fault rather than as a
    // silent timeout.
    {
        const char* cur = cmdline;
        const char* kkey = "init-wedge-panic=";
        while (cur != nullptr && *cur != '\0')
        {
            const char* hit = nullptr;
            // Find "init-wedge-panic=" anywhere in cmdline.
            for (const char* p = cur; *p != '\0'; ++p)
            {
                duetos::u32 i = 0;
                while (kkey[i] != '\0' && p[i] == kkey[i])
                {
                    ++i;
                }
                if (kkey[i] == '\0')
                {
                    hit = p + i;
                    break;
                }
            }
            if (hit == nullptr)
            {
                break;
            }
            duetos::u32 val = 0;
            while (*hit >= '0' && *hit <= '9')
            {
                val = val * 10u + duetos::u32(*hit - '0');
                ++hit;
            }
            duetos::arch::SetInitWedgePanicThreshold(val);
            break;
        }
    }

    duetos::diag::BootStepMark("scheduler-selftests");
    SerialWrite("[boot] Bringing up scheduler.\n");
    duetos::sched::SchedInit();
    // Per-task syscall-trail self-test — exercises the ring
    // logic on the current (kboot) task before any user task
    // can populate it. Restores the pre-test state on exit so
    // a panic that fires later doesn't surface synthetic
    // entries. Cheap and gives us boot-time evidence the dump
    // section's mechanism works (the section itself only
    // appears on a panic from a task that issued syscalls,
    // which kboot itself never does).
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::sched::SyscallTrailSelfTest();
        // Minidump self-test — validates the .dmp builder's
        // header / version / stream-count shape against a
        // synthetic context. Builds into the static buffer but
        // does NOT egress to debugcon, so a clean boot leaves
        // the host's `duetos.dmp` file empty.
        duetos::diag::minidump::MinidumpSelfTest();
        // MLFQ band-ordering + escape-valve acceptance test
        // (T8-01-followon). Structural — runs on a scratch per-CPU
        // runqueue, so it needs no APs/topology and is deterministic
        // on a 1-CPU TCG guest. Proves high->low band pop order plus
        // the anti-starvation escape valve.
        duetos::sched::MlfqPreemptSelfTest();
        // Bounded Priority Inheritance self-test (Wave 7): proves owner
        // boost on contention, waiter-exit recomputation with multi-mutex
        // preservation, transitive lock-chain propagation (depth capped),
        // and idle decay suppression while holding a PI boost.
        duetos::sched::SchedPiSelfTest();
        // B2-followup Steps 3b & 4 (Wave 18): 2-deep ctxsw lock handoff +
        // LIFO unwind, lockdep held-set seeding/stripping, try-steal backoff
        // budgets, and per-CPU lockless fastpath gate.
        duetos::sched::SchedB2Steps3b4SelfTest();
    }
    // Idle task FIRST so the runqueue is never empty — even if the
    // reaper or any subsequent worker blocks before the boot task
    // spawns anything else, Schedule() always has a fallback to
    // pick. Supersedes the "ensure SmpStartAps has a runnable peer"
    // workaround that used to depend on worker creation order.
    duetos::sched::SchedStartIdle("idle-bsp");
    duetos::sched::SchedStartReaper();

    // Cyclic subsystem (Solaris/illumos-style level-rule timer
    // callbacks). Install AFTER SchedInit + idle + reaper are
    // running — Install spawns the Low-level dispatcher kthread.
    // The self-test runs unconditionally (PoisonAllocSelfTest /
    // RegistrySelfTest convention) so a release boot still gets
    // the "init-with-validation" coverage; the cyclic ABI is too
    // load-bearing on the first slice to gate behind kBootSelfTests.
    // Only the registration happens here; CyclicSelfTestFinish grades the
    // fires at the end of device bring-up, so nothing sleeps waiting for them.
    duetos::time::CyclicInstall();
    duetos::time::CyclicSelfTestStart();
    // UI sound cues end their notes from a cyclic timer.
    duetos::drivers::video::SoundCueInit();

    // Security self-tests that need a live lease clock and a scheduled boot
    // task. The security block in BootBringupDesktop runs before HPET/timekeeper
    // exist (MonotonicNs() == 0 there), so its lease legs fail closed instead of
    // running; and AuthAddUser's mutex needs the scheduler (MutexLock panics
    // before task installation). Re-run the grace cache test and the
    // session-binding test here. The login gate is already armed by now (the
    // input feeders that could drive it start later), so the binding test uses
    // its own account with a random password and logs in and out itself.
    // The binding test uses its own account, so it needs no admin credential.
    DUETOS_BOOT_SELFTEST(duetos::security::GraceCacheSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::BrokerSessionBindingSelfTest());
    // Remote desktop input is a Remote line (needs a task context: after SchedInit).
    DUETOS_BOOT_SELFTEST(duetos::core::LoginDesktopChannelSelfTest());

    // Pre-stage the boot-time stress driver mode (no task spawn yet
    // — that happens later from kernel_main once the shell + ring3
    // smokes are queued). Sets the `StressDriverArmed()` flag so the
    // autonomic engine's first SecurityEscalate evaluation (the
    // engine inits later in BootBringupDevices, then ticks from the
    // env-monitor task) already sees stress mode active and
    // suppresses the escalation. Without this pre-stage, on
    // x86_64-debug the engine fires SecurityEscalate at ~t=30s
    // (UBSAN / red-zone audit raises a kernel-integrity finding
    // before the bringup-tail StressDriverArm call runs at ~t=50s),
    // flips guard mode to Enforce, and the ring3-hello-pe smoke
    // that follows traps on the 10s default-deny prompt — eating
    // the entire stress window. Idempotent: the later
    // StressDriverArm() call re-parses safely and only spawns the
    // driver task once.
    duetos::core::diag::StressDriverStageMode(cmdline);

    // Address-space isolation self-test — direct assertion that a
    // user page mapped in one AS is invisible in a sibling AS, and
    // that AddressSpaceActivate flips CR3 correctly. Routed through
    // Phase::Sched: AddressSpaceMapUserPage takes an `RwLock` whose
    // `MutexLock` slow path needs `Current()` and the wait-queue
    // machinery, so the test must run after `SchedInit`.
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "address-space-selftest",
                                              []()
                                              {
                                                  duetos::mm::AddressSpaceSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "section-lifetime-selftest",
                                              []()
                                              {
                                                  duetos::subsystems::win32::section::SectionLifetimeSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Phase::Sched (plan A1-followup, 2026-04-28). RwLock state-
        // machine self-test + the two contention self-tests (RwLock +
        // SeqLock) all need the scheduler online to spawn the helper
        // tasks they use. Routing them through the registry keeps
        // their ordering visible without changing observable behavior.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "rwlock-selftest",
                                              []()
                                              {
                                                  duetos::sync::RwLockSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "seqlock-contention-selftest",
                                              []()
                                              {
                                                  duetos::sync::SeqLockContentionSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "rwlock-contention-selftest",
                                              []()
                                              {
                                                  duetos::sync::RwLockContentionSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // KMailbox stress test (plan B1-followup, 2026-04-28). 4
        // producer × 4 consumer tasks racing on capacity-8 mailbox.
        // Verifies the not_full / not_empty condvar wiring under
        // real producer/consumer contention.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "kmailbox-stress",
                                              []()
                                              {
                                                  duetos::ipc::KMailboxContentionSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "handle-table-contention-selftest",
                                              []()
                                              {
                                                  duetos::ipc::HandleTableContentionSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Kernel work pool — N worker threads pulling work items
        // from a shared bounded FIFO. Self-test fans 256 increment
        // ops out across 4 workers with a queue intentionally
        // smaller than the item count, so Submit's blocking path
        // gets exercised alongside Drain quiescence and Shutdown
        // teardown.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "workpool-selftest",
                                              []()
                                              {
                                                  duetos::sched::WorkPoolSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Split per-CPU counter (cpu::PercpuCounter). Drives Add /
        // Fold / ReadExact / ReadApproximate from the BSP first,
        // then from a 4-worker workpool to exercise per-CPU stash
        // isolation under concurrent writers. Lives in Phase::Sched
        // because the multi-CPU half spawns workpool tasks.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "percpu-counter-selftest",
                                              []()
                                              {
                                                  duetos::cpu::PercpuCounterSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Slab allocator — fixed-size object cache layered over
        // KMalloc. Self-test exercises alloc / free / multi-slab
        // grow / LIFO reuse / Destroy lifecycle. Runs in
        // Phase::Sched because the per-cache mutex requires the
        // scheduler to be online; uncontended fast path doesn't
        // block but the mutex still inspects the scheduler's
        // current-task slot.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "slab-selftest",
                                              []()
                                              {
                                                  duetos::mm::SlabSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // IOCP completion-port primitive (`kernel/ipc/iocp.{h,cpp}`).
        // Moved to Phase::Sched because the post / pop / wait paths
        // serialise through an embedded `sched::Mutex` and the
        // blocking-wait variant parks on a `sched::Condvar` —
        // both require the scheduler to be online. KMalloc is up
        // by this phase too, so the KObject-promotion half still
        // runs end to end.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "iocp-selftest",
                                              []()
                                              {
                                                  SerialWrite("[boot] Exercising IOCP completion-port primitive.\n");
                                                  duetos::ipc::IocpSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Deliberate fault-injection harness (kernel/diag/fault_inject).
        // Only the recoverable OomSlab class runs at boot — the panic
        // and NullDeref classes are non-returning and would halt the
        // box. The self-test exists so the recoverable-OOM path is
        // exercised every boot, not just when an operator types the
        // shell command. Same Phase::Sched bucket as the slab self-
        // test because the harness creates its own SlabCache and so
        // shares the slab subsystem's "scheduler must be online"
        // prerequisite.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "fault-inject-selftest",
                                              []()
                                              {
                                                  duetos::diag::fault_inject::FaultInjectSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // Dynamic event tracer self-test (plan D2). Verifies the
        // lockless append + snapshot + ordering invariants with
        // synthesised events. The tracer itself is a passive
        // surface; the boot path doesn't write any events through
        // it today (instrumentation points are added at the call
        // sites that want them, not centrally).
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "event-trace-selftest",
                                              []()
                                              {
                                                  duetos::diag::EventTraceSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // PMU sample profiler (plan D3) — same shape as event_trace
        // but for sampled RIPs. The sampling source is the NMI
        // watchdog's counter-0 overflow handler
        // (arch/x86_64/nmi_watchdog.cpp), which calls PerfRecord
        // with the interrupted RIP, CPU, pid and a bounded caller
        // chain at the watchdog's period.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "perf-profile-selftest",
                                              []()
                                              {
                                                  duetos::diag::PerfProfileSelfTest();
                                                  duetos::diag::profiler::CheckpointProfilerSelfTest();
                                                  duetos::proc::checkpoint::CheckpointPerfCliSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // RCU (plan B1.4) — quiescent-state read-copy-update keyed
        // off the scheduler tick. Self-test queues a callback,
        // drives a tick, asserts the callback fires once. RcuTick
        // is already wired into OnTimerTick by this point.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "rcu-selftest",
                                              []()
                                              {
                                                  duetos::sync::RcuSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        // GDB serial stub (plan D7) — protocol parser + canned
        // responses for the commands a GDB session sends on
        // connect. v0 isn't wired into the COM2 RX path yet; the
        // self-test drives synthesised conversations through the
        // parser directly.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "gdb-stub-selftest",
                                              []()
                                              {
                                                  duetos::diag::gdb::GdbServerSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }

    // KMalloc small-allocation slab routing: build the eight irq-safe
    // route caches and flip routing on. Functionality, not a test —
    // registered OUTSIDE the kBootSelfTests gate so release boots get
    // O(1) small allocations too. Same Phase::Sched bucket as the slab
    // self-test (which runs first by registration order, exercising
    // the slab machinery unrouted before routing goes live); the
    // route caches themselves use irq-safe spinlock mode and have no
    // scheduler dependency.
    duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "kmalloc-slab-routing-init",
                                          []()
                                          {
                                              duetos::mm::KMallocSlabRoutingInit();
                                              return duetos::core::Result<void>{};
                                          });
    if constexpr (duetos::core::kBootSelfTests)
    {
        // Immediately after init so the first routed allocations of
        // the boot are the self-test's own — its LIFO-reuse and
        // counter-delta assertions see a quiet routing layer.
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "kmalloc-route-selftest",
                                              []()
                                              {
                                                  duetos::mm::KMallocRouteSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }

    // AdaptiveMutex is now a compatibility facade over sched::Mutex;
    // it does not spin. This exercises scheduler-owned lifetime
    // accounting, the TryLock and diagnostic-publication surfaces,
    // lockdep round-trip, and exact FIFO hand-off under contention.
    // Routed through Phase::Sched because the live path requires a
    // current Task and the contention case spawns workers. (A complete
    // pre-SchedInit BSP Lock/Unlock pair is intentionally a no-op and
    // is not the path this test validates.) Registered OUTSIDE the
    // `if constexpr (kBootSelfTests)` gate above. AdaptiveMutex keeps
    // sched::Mutex's Internal ownership class: cancellation never detaches
    // or abandons it, and task finalization waits for the owner to unlock.
    // The cancellable/abandonable contract belongs only to user KMutex.
    // The raw-owner UAF and
    // SMP check-to-park lost-wake classes that delegation removes are
    // runtime properties, so release boots retain this regression gate.
    // The bounded test prints one terminal success sentinel.
    duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Sched, "adaptive-mutex-selftest",
                                          []()
                                          {
                                              duetos::sync::AdaptiveMutexSelfTest();
                                              return duetos::core::Result<void>{};
                                          });

    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Sched), "boot", "RunPhase Sched");

    // KObject + HandleTable infrastructure self-tests (plan A3).
    // Verifies refcount + destroy-on-zero, plus the table's
    // insert/lookup/duplicate/remove/drain matrix. The
    // infrastructure is purely additive — existing per-type
    // handle arrays on Process keep working unchanged. Migration
    // of any current handle surface is tracked as a follow-up.
    DUETOS_BOOT_SELFTEST(duetos::ipc::KObjectSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::HandleTableSelfTest());
    // Per-handle rights extension — ceiling-vs-floor model on top
    // of effective Process capability snapshots. Exercises type-allowed masking,
    // caps-derived narrowing, dup-with-narrow, escalation refusal,
    // HandleReplace atomicity, and HandleCheckRight gating.
    //
    // Run UNCONDITIONALLY (not gated by DUETOS_BOOT_SELFTEST) — the
    // rights model is the security floor for every handle-mediated
    // syscall, and a regression here is a hard stop. The test is
    // cheap (no scheduler dependency, ~µs of work) and emits a
    // single `[handle-rights] self-test OK` sentinel on success so
    // CI can grep for it. Same convention as adaptive-mutex below.
    duetos::ipc::HandleRightsSelfTest();
    // Concrete KMutex subclass self-test (plan A3-followup) —
    // demonstrates the full HandleTable round-trip on a real
    // type with refcounted storage. Existing per-type Win32
    // mutex array on Process keeps its own syscall surface; the
    // SYS_MUTEX_* migration is a separate, larger slice (the
    // Win32 ABI semantics — kWaitObject0 / kWaitTimeout, infinite
    // waits, deadlock-detect callbacks — are non-trivial to
    // unwind from the existing per-type array).
    DUETOS_BOOT_SELFTEST(duetos::ipc::KMutexSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::KEventSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::KSemaphoreSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::KMailboxSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::KWaitableSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::KFileSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::NamedKObjectSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::ipc::NamedPipeSelfTest());
    // Kernel-resident APC queue (T8-02). Exercises queue / drain
    // / cross-tid isolation / capacity overflow on a stand-in
    // Process so any regression in apc_syscall.cpp is caught
    // before a real PE drives QueueUserAPC / NtQueueApcThread.
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::ApcSelfTest());
    // Win32 multi-heap allocator (T5-02). First-fit + split +
    // LIFO-reuse + OOM round-trip on a flat-buffer mini-walker
    // that mirrors the binding-based production code path.
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::Win32HeapSelfTest());
    // VirtualAlloc reserve/commit region tracker (T5-01 partial).
    // Verifies the bitmap state-machine: reserve, partial commit,
    // partial decommit, release, capacity overflow.
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::Win32VmapSelfTest());
    // Linux fd-table helper self-test (Linux fd → KFile
    // migration). Exercises LinuxFdAllocLowest / AttachKFile /
    // Dup / SetCloexec / CloseOnExec / Close on a stand-in
    // Process so the helper plumbing — including the per-pool
    // release-callback dispatch through KFileDestroy — is
    // verified before any real Linux ABI workload reaches the
    // syscall surface.
    DUETOS_BOOT_SELFTEST(duetos::core::LinuxFdSelfTest());
    // Soft-lockup detector (plan D4). The detector itself is
    // already wired into the timer-IRQ tail (`OnTimerTick`), so
    // a real lockup would already be surfaced; the self-test
    // drives the state machine with synthesised inputs (idle
    // skip, threshold trigger, rate limit, per-TID reset) to
    // confirm the gating logic is correct before any real
    // workload exercises it.
    DUETOS_BOOT_SELFTEST(duetos::diag::SoftLockupSelfTest());

    // Hung-task detector (the deadlock / lost-wakeup
    // complement to soft-lockup). The detector is wired into
    // the heartbeat task and will run on every beat once
    // we're past this point; the self-test spawns a real
    // Blocked task, rewinds its block-start anchor, and
    // confirms the walker fires + the per-TID rate limit
    // suppresses re-warns. Must run AFTER SchedInit + the
    // reaper start (the self-test fixture relies on the
    // reaper to clean its victim up); the boot-bringup order
    // satisfies that by construction.
    DUETOS_BOOT_SELFTEST(duetos::diag::HungTaskSelfTest());

    // kstat registry (unified machine-readable statistics
    // surface). The self-test runs synthetic register /
    // read / walk / dup-reject probes against a clean
    // registry before any heartbeat-driven production
    // entries are added; running it here keeps the bug
    // floor for "registration races with first read"
    // visible at boot rather than at first heartbeat.
    // Unconditional (not gated by `kBootSelfTests`) — kstat
    // is small and the test is cheap; a broken kstat would
    // quietly mis-report every other subsystem's stats once
    // consumers attach.
    duetos::diag::KstatSelfTest();

    // FMA (Fault Management Architecture) skeleton. Sits beside
    // FaultReactDispatch as the cross-correlation surface: every
    // detector that already posts to FaultReactDispatch also posts
    // an ereport, and the diagnosis engine walks the ereport ring
    // every heartbeat looking for patterns (ECC retention, repeated
    // driver faults, kernel-integrity drift). Unconditional —
    // skeleton, three rules, suspect ring of 64; the cost is one
    // bounded walk per heartbeat.
    duetos::diag::fma::FmaInstall();
    duetos::diag::fma::FmaSelfTest();
}

// Device + late-bring-up: PS/2 kbd/mouse, PCI enumeration,
// VirtIO/MEI, GPU, audio, network + storage stacks, security
// surface, Start-menu app scan, read-only FS shells, the
// bringup-complete metrics checkpoint and the tmpfs log-sink
// sanity check. Pure code motion out of kernel_main: the only
// crossed local is the boot cmdline string (netsmoke=force
// probe); every other effect lands on global/subsystem state.
void BootBringupDevices(bool force_net_smoke)
{
    using namespace duetos::arch;
    using namespace duetos::mm;

    duetos::diag::BootStepMark("ps2");
    SerialWrite("[boot] Bringing up PS/2 keyboard.\n");
    duetos::drivers::input::Ps2KeyboardInit();

    SerialWrite("[boot] Bringing up PS/2 mouse.\n");
    duetos::drivers::input::Ps2MouseInit();

    // S3 suspend participants. Registered HERE, between the PS/2
    // bring-up and the PCI enumeration, because this is the widest
    // window in which the machine is fully alive (LAPIC / IOAPIC /
    // HPET / tick / serial / PS-2) yet owns no device that cannot
    // survive a power cycle. The `s3test=1` live cycle below therefore
    // exercises a real suspend with the refusal gate consulted for
    // real, not bypassed — storage and NIC drivers, which do veto,
    // attach several hundred lines later.
    SerialWrite("[boot] Registering S3 suspend participants.\n");
    duetos::power::PowerSuspendInit();
    // FindBootCmdline(0) reads the cache primed during early boot —
    // the low identity map that held the Multiboot2 info is long gone
    // by here, so re-walking it would fault.
    DUETOS_BOOT_SELFTEST(duetos::power::PowerSuspendSelfTest(
        duetos::core::CmdlineMatches(duetos::core::FindBootCmdline(0), "s3test", "1")));

    duetos::diag::BootStepMark("pci-enum");
    SerialWrite("[boot] Enumerating PCI bus.\n");
    duetos::drivers::pci::PciEnumerate();
    DUETOS_BOOT_SELFTEST(duetos::drivers::pci::PciRescanSelfTest());
    duetos::drivers::pci::SmbusI2cProbe();
    DUETOS_BOOT_SELFTEST(duetos::drivers::pci::SmbusI2cSelfTest());

    // NetStackInit starts the TCP timer task, so it belongs after scheduler
    // bring-up, but every protocol table and built-in interface self-test must
    // be complete before a driver can publish a binding or deliver RX. PCI
    // enumeration is passive; VirtioInit and NetInit below are the first
    // activation points.
    duetos::diag::BootStepMark("net-stack-virtio");
    SerialWrite("[boot] Bringing up network stack before NIC activation.\n");
    duetos::net::NetStackInit(duetos::core::FindBootCmdline(0));

    SerialWrite("[boot] Probing VirtIO PCI devices.\n");
    // Register the deferred secret-store re-seal handler before VirtioInit so
    // both boot bring-up (after TPM / initial virtio-rng probe) and any later
    // `drivers/virtio` fault-domain restart (which re-runs VirtioInit ->
    // VirtioRngProbe -> PullEntropy) can flush boot-time seals that were
    // refused while the entropy pool was unseeded.
    duetos::security::PersistenceSetDeferredSealHandler(
        []() -> bool
        {
            KLOG_INFO("persistence", "entropy pool seeded after refused seals; re-sealing auth + rbac stores");
            const bool auth_ok = duetos::core::AuthSyncPersisted();
            const bool rbac_ok = duetos::security::RbacSyncPersisted();
            if (!auth_ok || !rbac_ok)
            {
                KLOG_WARN_2V("persistence", "deferred re-seal incomplete", "auth_ok", auth_ok ? 1u : 0u, "rbac_ok",
                             rbac_ok ? 1u : 0u);
                return false;
            }
            return true;
        });
    duetos::drivers::virtio::VirtioInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::virtio::VirtioInputSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::virtio::VirtioSelfTest());

    // No CPU RNG, TPM or virtio-rng credit yet (pre-RDRAND CPU): if the
    // health-tested TSC-jitter source was refused before AuthInit, this is its
    // one retry, so the deferred seals below and SealBootAttach can still seal
    // this boot. No-op once the pool is seeded.
    (void)::duetos::core::RandomCollectJitter();

    // On a CPU without RDRAND the entropy pool is first seeded by TPM credit
    // (TpmInit, KernelServices) or the virtio-rng probe just above, both of
    // which run after AuthInit and the RamVol auth flush; PersistenceEncode
    // refused those seals. Flush once here (no-op when nothing was refused or
    // the pool is still unseeded). If the boot-time pull timed out or failed
    // the health check, the `drivers/virtio` fault-domain restart callback
    // (`kernel/drivers/virtio/virtio.cpp`) also calls
    // PersistenceFlushDeferredSeals() after re-running VirtioInit.
    // SealBootAttach below supersedes the auth store as it would after any
    // earlier account change.
    (void)duetos::security::PersistenceFlushDeferredSeals();

    // Initialise the ME/PSP fence BEFORE the coprocessor probes
    // so each probe can register its BAR + BDF immediately after
    // its own probe-time mapping completes.
    duetos::diag::BootStepMark("platform-detect");
    SerialWrite("[boot] Arming Intel ME / AMD PSP fence.\n");
    duetos::security::MePspGuardInit();

    SerialWrite("[boot] Detecting Intel MEI/HECI devices.\n");
    duetos::drivers::mei::MeiInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::mei::MeiSelfTest());

    SerialWrite("[boot] Detecting AMD PSP / SMU devices.\n");
    duetos::drivers::psp::PspInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::psp::PspSelfTest());

    SerialWrite("[boot] Detecting NPU / AI-accelerator devices.\n");
    duetos::drivers::npu::NpuInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::npu::NpuSelfTest());

    duetos::diag::BootStepMark("gpu");
    SerialWrite("[boot] Detecting GPUs.\n");
    duetos::drivers::gpu::GpuInit();
    // drivers/gpu domain lock, with the scanout live: every entry point
    // fails closed while another owner (a driver-domain restart) holds the
    // domain, and a re-created scanout is put back in the DPMS state.
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::GpuDomainSelfTest());
    // Opt-in restart-vs-flush/modeset/DPMS stress (`gpu-restart-stress=1`) is
    // armed post-SmpStartAps in main.cpp alongside StressDriverArm so all CPUs
    // are online before the stress storm runs.
    // drivers/gpu fault domain self-registers via
    // KERNEL_INITCALL(Drivers, "drivers/gpu.module", ...) in
    // `kernel/drivers/gpu/gpu.cpp`.

    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::EdidSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::CvtSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::DpmsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::Cea861SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::intel::IntelGscFwSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::intel::IntelForcewakeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::intel::IntelGgttSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::intel::IntelGpuCmdsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::intel::IntelDisplaySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::intel::IntelRcsRingSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::amd::AmdGfxFwSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::amd::AmdCpRingSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::amd::AmdGpuCmdsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::amd::AmdCpUcodeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::nvidia::NvidiaGspFwSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::nvidia::NvidiaGspSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::GpuResourcesSelfTest());

    duetos::diag::BootStepMark("net-services");
    SerialWrite("[boot] Bringing up firmware loader (scaffold).\n");
    duetos::core::FwLoaderInit();
    DUETOS_BOOT_SELFTEST(duetos::core::FwPackageSelfTest());
    duetos::net::wireless::diag::Init();
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::FirmwarePolicySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::IwlFirmwareSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::IwlFirmwareBuilderSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::RtlFirmwareSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::BcmFirmwareSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::AthHtcFirmwareSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::AthHtcUploadSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::AthHtcSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::Mt76FirmwareSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::WirelessInventorySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::BeaconSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::bluetooth::HciSelfTest());
    duetos::net::bluetooth::BluetoothDiagInit();
    DUETOS_BOOT_SELFTEST(duetos::net::bluetooth::BluetoothDiagSelfTest());
    duetos::net::bluetooth::BtHidInit();
    DUETOS_BOOT_SELFTEST(duetos::net::bluetooth::BtHidSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::bluetooth::BtUpperStackSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::UnicodeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::BmpSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::TgaSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::DateTimeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::DeflateSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::ZipReaderSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::GzipZlibSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::PngSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::JpegDecoderSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::util::Adler32SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::Sha1SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::Sha256SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::Sha512SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::Ed25519SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::ChaCha20Poly1305SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::Blake2sSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireguard::WireGuardSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::HmacSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::Pbkdf2SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::PrfSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::AesSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::AesKeyWrapSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::AesGcmSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::AesCcmSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::BigIntSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::asn1::Asn1SelfTest());
    DUETOS_BOOT_SELFTEST_CI(duetos::crypto::RsaSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::crypto::HkdfSelfTest());
    DUETOS_BOOT_SELFTEST_CI(duetos::crypto::x509::X509SelfTest());
    DUETOS_BOOT_SELFTEST_CI(duetos::net::tls::TlsSelfTest());
    DUETOS_BOOT_SELFTEST_CI(duetos::security::PasswordHashSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::EapolSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::FourWaySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::GcmpSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::CcmpSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::WNetifCipherSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::regdb::SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::WdevSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::MlmeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::IwlUploadSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::IwlRingsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::RtlUploadSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::net::BcmUploadSelfTest());
    // End-to-end loopback self-test exercises the entire control
    // tier (scan + auth + assoc + 4-way handshake) against a
    // software FakeAp peer + LoopbackDriver. Equivalent to
    // Linux's `mac80211_hwsim` for our stack.
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::test::WirelessE2ESelfTest());

    // System name-resolution policy: every NetDnsQueryA now routes through
    // net/name_resolver (literal, .local via mDNS, DoH when the admin enabled
    // it, else plain UDP). No listener: the mDNS responder stays off until
    // `resolver mdns respond on`.
    duetos::net::resolver::ResolverInit();

    // RDP TCP listener: register the platform and the shell verbs. Nothing
    // is bound; an admin opens it with `rdp listen start` (loopback only
    // unless --external).
    duetos::net::rdp::listener::ListenerInit();

    // DRSH remote-access service: initialise state structures but
    // do NOT start a listener. The admin opts in via `drshd passwd
    // ...` + `drshd start` once the service is wanted. Self-test
    // round-trips one encrypted frame through the in-memory transport.
    duetos::net::drsh::DrshInit();
    DUETOS_BOOT_SELFTEST(duetos::net::drsh::DrshSelfTest());

    // Anchor the generated authority-bound service package in fixed kernel
    // storage. This stages sealed images and opens the runtime substrate;
    // ServiceBootstrapLiveActivateAllV1 (called later from main) creates
    // the Process/Task graphs; each service then calls MARK_READY when it
    // serves, MARK_DORMANT when it is healthy but not serving (DP-23).
    const ServiceBootstrapLiveResultV1 service_bootstrap = ServiceBootstrapLiveInitializeV1();
    if (service_bootstrap.status == ServiceBootstrapLiveStatusV1::CompatibilityRequired)
    {
        KLOG_INFO_2V("core/service-bootstrap",
                     "package staged and runtime open; activation disabled, compatibility manager retained", "services",
                     service_bootstrap.generated_service_count, "package-pages", service_bootstrap.package_owned_pages);
    }
    else
    {
        KLOG_WARN_S("core/service-bootstrap", "live anchor failed; compatibility manager retained", "status",
                    ServiceBootstrapLiveStatusNameV1(service_bootstrap.status));
        if (service_bootstrap.status == ServiceBootstrapLiveStatusV1::StageFailed)
        {
            KLOG_DEBUG_S("core/service-bootstrap", "live anchor stage result", "status",
                         ServiceBootstrapStageStatusName(service_bootstrap.stage.status));
        }
        else if (service_bootstrap.status == ServiceBootstrapLiveStatusV1::RuntimeFailed ||
                 service_bootstrap.status == ServiceBootstrapLiveStatusV1::RuntimeFailedStageDiscardFailed)
        {
            KLOG_DEBUG_S("core/service-bootstrap", "live anchor runtime result", "status",
                         ServiceRuntimeStatusNameV1(service_bootstrap.runtime.status));
            KLOG_DEBUG_S("core/service-bootstrap", "live anchor discard result", "status",
                         ServiceBootstrapStageStatusName(service_bootstrap.discard_status));
        }
    }

    // The compatibility manager remains the live launcher until authenticated
    // endpoint activation is implemented and its generated marker is true. It
    // builds the old runtime table without spawning; the autostart set launches
    // later, after ramfs snapshots. Its self-test covers crash-loop limiting.
    duetos::core::ServiceManagerInit();
    DUETOS_BOOT_SELFTEST(duetos::core::ServiceManagerSelfTest());

    duetos::diag::BootStepMark("nics");
    SerialWrite("[boot] Detecting NICs.\n");
    if (!duetos::drivers::net::NetInit())
        SerialWrite("[boot] NIC registry unavailable (transition or quarantined teardown).\n");
    // Stop and start the network drivers twice (tools/test/e1000e-msix-smoke.py).
    if (duetos::core::CmdlineContains(duetos::core::FindBootCmdline(0), "nic-restart-selftest"))
        duetos::drivers::net::NetRestartSelfTest();
    // drivers/net fault domain self-registers via
    // KERNEL_INITCALL(Drivers, "drivers/net.module", ...) in
    // `kernel/drivers/net/net.cpp`.

    // Read-only hardware telemetry probes — PCI, GPU and NIC are all up
    // by here, so each reader can report what it found.
    SerialWrite("[boot] Reading hardware telemetry (SPI / GPU / NIC / Wi-Fi regulatory / UEFI).\n");
    duetos::arch::SpiFlashProbe();
    duetos::drivers::gpu::GpuTelemetryProbe();
    duetos::drivers::net::NicTelemetryProbe();
    duetos::net::wireless::RegTelemetryProbe();
    duetos::arch::UefiNvramProbe(g_uefi_read_vars);

    duetos::diag::BootStepMark("usb");
    SerialWrite("[boot] Detecting USB host controllers.\n");
    duetos::drivers::usb::UsbInit();
    duetos::drivers::usb::xhci::XhciInit();
    // Register xHCI as a restartable fault domain. Init() is
    // already idempotent (early-return on g_init_done), so the
    // domain's init hook just wraps it in a Result<void>.
    {
        auto xhci_init = []() -> duetos::core::Result<void>
        {
            duetos::drivers::usb::xhci::XhciInit();
            return {};
        };
        auto xhci_teardown = []() -> duetos::core::Result<void> { return duetos::drivers::usb::xhci::XhciShutdown(); };
        duetos::security::RegisterDriverDomain("drivers/usb/xhci", xhci_init, xhci_teardown);
    }
    if (g_xhci_restart_selftest)
        duetos::drivers::usb::xhci::XhciRestartFrameSelfTest();
    // USB mass storage: the "usb-msc" worker binds Bulk-Only sticks / disks
    // enumerated above (and ones enumerated later), registers each as a
    // block device, and the sysvol-settle task's storage passes (or, after
    // the settle window, its hotplug watcher) GPT / FAT32 probe them.
    duetos::drivers::usb::msc::MscInit();
    // USB network and Bluetooth adapters are not probed here: the "usb-bind"
    // task (usb_class_bind.cpp) starts them after boot, once enumeration has
    // finished with the device and nobody is at the sign-in screen.
    DUETOS_BOOT_SELFTEST(duetos::drivers::usb::hid::HidSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::input::HidKeyboardSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::input::GamepadSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::input::touchpad::TouchpadSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::input::touchpad::TouchpadHidSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::input::touchpad::TouchpadPtpSelfTest());
    // Built-in touchpads on an I2C bus. Unless ACPI names such a device, no I2C
    // transfer is made and no controller register is written.
    duetos::drivers::input::I2cHidTouchpadInit(duetos::core::FindBootCmdline(0));
    DUETOS_BOOT_SELFTEST(duetos::drivers::usb::UsbClassDescriptorSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::usb::BtusbSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::bluetooth::uart::BtUartSelfTest());
#ifdef DUETOS_BTUART_COM2_AUTOSTART
    // Test fixture only (tools/qemu/bt-uart-smoke.sh: BlueZ btvirt on COM2).
    // OFF by default: probing a COM port with HCI_Reset would disturb
    // whatever else is wired there. Production attach is the `bt uart` shell
    // command until ACPI serdev enumeration lands.
    if (!duetos::drivers::serial::BtUart16550Attach(0x2F8u, 115200u, 0u))
        KLOG_WARN("drivers/serial/bt-uart", "COM2 autostart failed");
#endif
    DUETOS_BOOT_SELFTEST(duetos::drivers::usb::UsbAudioSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::ipp::UvcPrinterIppSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::spooler::PrintSpoolerSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::usb::xhci::HotplugRecoverySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::SdhciUsb4SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::SdhciUsb4BusSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::usb::msc::MscSelfTest());

    // ath9k_htc USB Wi-Fi adapters (AR9271 / AR7010 family) are the
    // canonical open-firmware Wi-Fi target — `qca/open-ath9k-htc-firmware`
    // ships rebuildable images that the firmware loader prefers via
    // the `/lib/firmware/duetos/open/ath9k-htc/` namespace before
    // any vendor blob path. AthHtcInit walks the live xHCI PortRecord
    // cache, matches VID/PID, and runs the HTC firmware download
    // protocol for each adapter found.
    duetos::drivers::net::AthHtcInit();
    // Wireless hardware inventory: emit a single, easy-to-grep boot-log
    // block that lists every detected Wi-Fi adapter and the firmware
    // basename it needs. First thing a real-hardware tester reads.
    duetos::net::wireless::WirelessInventoryDump();

    duetos::diag::BootStepMark("audio");
    SerialWrite("[boot] Detecting audio controllers.\n");
    duetos::drivers::audio::AudioInit();
    // drivers/audio fault domain self-registers via
    // KERNEL_INITCALL(Drivers, "drivers/audio.module", ...) in
    // `kernel/drivers/audio/audio.cpp`.
    DUETOS_BOOT_SELFTEST(duetos::drivers::audio::hda::VerbEncodingSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::audio::hda::HdaJackSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::audio::hda::HdaJackInventorySelfTest());

    // Audio backend (slice 2 of the ToaruOS port). Wires the HDA
    // driver's StreamArm + codec configuration into a buffer ring
    // a producer can submit S16LE/48 kHz/stereo PCM into. RUN
    // stays at 0 — playback only starts when a future producer
    // (winmm thunk, system-beep driver) calls Start() with audio
    // in the ring. See wiki/drivers/Audio.md and
    // wiki/advanced/Toaru-Port-Plan.md.
    {
        auto r = duetos::subsystems::audio::Init();
        if (!r.has_value())
        {
            // Init() already logged the specific failure reason
            // (no HDA, allocation failed, codec walker found no
            // output path, etc.). One additional line records the
            // overall outcome for grep-friendliness.
            SerialWrite("[audio-backend] init did not complete — see preceding [audio-backend] line for cause\n");
        }
    }
    DUETOS_BOOT_SELFTEST(duetos::subsystems::audio::SelfTest());

    duetos::diag::BootStepMark("power-env");
    SerialWrite("[boot] Bringing up power / thermal shell.\n");
    duetos::drivers::power::PowerInit();

    // Compose the unified environment view now that hypervisor /
    // CPU census / RAM / NUMA / power+thermal are all live. Emits
    // the canonical `[env] ...` banner; later slices add the
    // monitor task + ACPI SCI power-event path on top of the query
    // API this establishes.
    SerialWrite("[boot] Composing environment view.\n");
    duetos::env::EnvironmentInit();
    DUETOS_BOOT_SELFTEST(duetos::env::EnvironmentSelfTest());
    // Autonomic engine: prime edge state + align the scheduler
    // power bias to the boot-derived policy, then the env-monitor
    // ticks it every poll (sense → decide → act).
    duetos::env::AutonomicInit();
    DUETOS_BOOT_SELFTEST(duetos::env::AutonomicSelfTest());
    // Learned-policy shield: prove the toggle surface (defaults, master
    // off/on, cmdline parse, ShieldApply passthrough) before the seam is
    // ever exercised. The seam (PolicyDecide) is now in AutonomicTick.
    DUETOS_BOOT_SELFTEST(duetos::env::PolicyShieldSelfTest());
    // Imitation neural policy (Slice 2): runs in shadow mode every tick
    // (computed + traced, rule floor still actuates). Self-test echoes the
    // host test's imitation coverage on-target.
    DUETOS_BOOT_SELFTEST(duetos::env::NeuralPolicySelfTest());
    // Spawn the env-monitor poller now that the scheduler is online
    // and the first snapshot is published. It re-composes on a
    // timed poll so cached state stays live (the "reactive" half);
    // slice 3 will additionally wake it on an ACPI SCI.
    duetos::env::EnvironmentMonitorStart();

    DUETOS_BOOT_SELFTEST(duetos::net::firewall::FwSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::nat::NatSelfTest());
    duetos::net::nat::NatInit();
    duetos::net::firewall::FwRegisterNatHook(&duetos::net::nat::NatFirewallHook);
#ifdef DUETOS_DRSH_AUTOSTART
    // Red-team fixture only.  The `true` external-policy argument is
    // required because QEMU user-mode host forwarding arrives from the
    // guest-side gateway, not 127.0.0.1. TCP must exist before the listener
    // task can claim a TCB; starting it above NetStackInit lets tcp::Init reset a
    // listener that has already been published.  The option is OFF by
    // default, so a production image never ships a known password.
    if (!duetos::net::drsh::DrshSetPassword("test") ||
        !duetos::net::drsh::DrshServerStart(duetos::net::drsh::kDrshDefaultPort, true))
    {
        KLOG_ERROR("net/drsh", "test autostart failed");
    }
    else
    {
        KLOG_WARN("net/drsh", "test autostart enabled (known password)");
    }
#endif

    // Activate the ME/PSP fence now that the firewall is online:
    // install AMT / vPro / IPMI port blocks and emit the boot-log
    // summary of every coprocessor host interface the kernel has
    // fenced. Selftest validates the deny path independently of
    // whether a real ME/PSP device was detected on this platform.
    SerialWrite("[boot] Activating ME/PSP guard (AMT / vPro firewall blocks).\n");
    duetos::security::MePspGuardActivate();
    DUETOS_BOOT_SELFTEST(duetos::security::MePspGuardSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::tcp::SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::tcp::TcpBbrSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::IoUringSelfTest());
    // Wireless data plane: full "join SSID → DHCP → ping gateway"
    // over a GCMP-encrypted link. Runs here because it needs the
    // IP stack (NetStackInit, above) live.
    DUETOS_BOOT_SELFTEST(duetos::net::wireless::test::WirelessDataPlaneSelfTest());
    // Mock "DuetOS-ISP" Wi-Fi backend, for test builds and `mockisp=1`
    // only: a user's `wifi scan` must not list a network that does not
    // exist. Needs WifiInit + the IP stack, both up by here.
    if (duetos::core::BootMockIspEnabled(
            duetos::core::kBootSelfTests,
            duetos::core::CmdlineMatches(duetos::core::FindBootCmdline(0), "mockisp", "1")))
    {
        duetos::net::wireless::MockIspInit();
        DUETOS_BOOT_SELFTEST(duetos::net::wireless::MockIspSelfTest());
    }
    DUETOS_BOOT_SELFTEST(duetos::core::IdleLockSelfTest());
    // Smoke test runs in its own task. v1 TCP allows the smoke
    // probe and any other concurrent listener to coexist; the v0
    // single-slot collision is gone. It talks to public hosts, so a
    // release boot needs `netsmoke=force` (core/boot_optins.h).
    // force_net_smoke is the `netsmoke=force` cmdline match,
    // evaluated by the caller where CmdlineMatches is in scope.
    duetos::net::NetSmokeTestStart(force_net_smoke);

    duetos::diag::BootStepMark("graphics-win32");
    SerialWrite("[boot] Bringing up graphics ICD.\n");
    duetos::subsystems::graphics::GraphicsIcdInit();
    DUETOS_BOOT_SELFTEST(duetos::subsystems::graphics::GraphicsIcdSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::graphics::spirv::SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::graphics::d2d::D2dDwriteSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::graphics::d2d::D2dVkDepthSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::graphics::d2d::D2dSyscallSelfTest());
    duetos::subsystems::win32::GdiInit();
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::controls::Win32ControlsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::controls::ControlsDispatchSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::controls::ControlsSyscallSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::IocpSyscallSelfTest());

    duetos::diag::BootStepMark("storage");
    SerialWrite("[boot] Bringing up block device layer.\n");
    duetos::drivers::storage::BlockLayerInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::storage::BlockLayerSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::storage::BlockOwnedRegionSelfTest());

    SerialWrite("[boot] Bringing up NVMe controller.\n");
    duetos::drivers::storage::NvmeInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::storage::NvmeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::storage::RaidSelfTest());

    SerialWrite("[boot] Bringing up AHCI controller(s).\n");
    duetos::drivers::storage::AhciInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::storage::AhciSelfTest());

    // SD host controllers (PCI 08h/05h). Before the GPT probe below so an SD
    // card's partitions are probed and mounted like any other disk. The
    // "sdhci" fault domain re-runs the bind after a teardown that resets
    // each slot and frees its DMA window only once DMA is proven stopped.
    // GAP: no S3 quiesce/resume for SD hosts (PowerSuspendRegister) -- revisit
    // when S3 runs on a laptop with a card reader.
    SerialWrite("[boot] Bringing up SD host controller(s).\n");
    duetos::drivers::storage::sdhci::SdhciPciInit();
    duetos::security::RegisterDriverDomain(
        "sdhci",
        []() -> ::duetos::core::Result<void>
        {
            duetos::drivers::storage::sdhci::SdhciPciInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            duetos::drivers::storage::sdhci::SdhciPciTeardown();
            return {};
        });

    // Register S3 quiesce/resume callbacks for NVMe, AHCI, and NIC
    // backends. Each prepare hook refuses cleanly if I/O or a NIC
    // operation is in flight, otherwise quiesces hardware/BME; each
    // resume hook re-initializes controller registers over existing
    // cached MMIO + DMA buffers without calling mm::MapMmio.
    duetos::power::PowerSuspendRegister("nvme", duetos::drivers::storage::NvmeSuspendPrepare,
                                        duetos::drivers::storage::NvmeSuspendResume);
    duetos::power::PowerSuspendRegister("ahci", duetos::drivers::storage::AhciSuspendPrepare,
                                        duetos::drivers::storage::AhciSuspendResume);
    duetos::power::PowerSuspendRegister("net", duetos::drivers::net::NetSuspendPrepare,
                                        duetos::drivers::net::NetSuspendResume);

    // Orderly reboot / power-off (power/shutdown.h): KernelReboot and
    // KernelHalt run these hooks before touching the chipset (session +
    // klog persist, block-layer flush, NVMe CC.SHN, AHCI standby). Also
    // installs the same flush ahead of S3 / S0ix driver prepare.
    duetos::power::PowerShutdownInit();

    // Security event ring + IR runbook: stand up the structured
    // event surface BEFORE any wall TU starts publishing. Storage
    // is constinit so a stray pre-init publish is safe; this call
    // just zeroes counters + logs the init.
    duetos::diag::BootStepMark("security-services");
    SerialWrite("[boot] Starting security event ring.\n");
    duetos::security::EventRingInit();
    DUETOS_BOOT_SELFTEST(duetos::security::EventRingSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::IrRunbookSelfTest());

    // Security guard must be live BEFORE any loader runs. Advisory
    // mode at boot: scans + logs, never blocks. Flip to Enforce via
    // the shell `guard enforce` once the boot-log is clean.
    SerialWrite("[boot] Starting security guard.\n");
    duetos::security::GuardInit();
    DUETOS_BOOT_SELFTEST(duetos::security::GuardSelfTest());

    // Canary file-self-defense init: seed per-boot dynamic
    // canary names from kernel entropy. MUST follow RandomInit
    // (already on the boot path above). Without this the
    // dynamic-canary slots stay empty and only the static
    // registry matches.
    SerialWrite("[boot] Seeding per-boot canary names.\n");
    duetos::security::CanaryInit();

    // Policy engine: snapshot the per-subsystem modes Guard /
    // Canary / Blockguard chose for themselves. Profile starts at
    // Default; operators flip to Lab/Production/Forensic via the
    // `policy` shell command.
    SerialWrite("[boot] Initializing security policy engine.\n");
    duetos::security::PolicyInit();
    DUETOS_BOOT_SELFTEST(duetos::security::PolicySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::PurpleTeamSelfTest());

    DUETOS_BOOT_SELFTEST(duetos::fs::TmpFsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::RamVolSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::quota::QuotaSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::quota::QuotaBridgeSelfTest());
    // Wave 22 transactional PkgVfsStore + CRC-32 DB persistence + RDP ops
    // bridge self-test. Lives here after RamVolInit + RamVolSelfTest so the
    // RamVol-backed /var/pkg store is online.
    DUETOS_BOOT_SELFTEST(duetos::fs::pkg::PkgRdpOpsSelfTest());

    duetos::diag::BootStepMark("gpt");
    SerialWrite("[boot] Probing GPT on block devices.\n");
    {
        // GptProbe scans with static scratch: hold the storage-pass mutex so
        // a deferred peexec= / elfexec= volume wait (spawned by the desktop
        // bring-up, which runs first) never probes at the same time.
        duetos::fs::SystemVolumeStoragePassScope storage_pass;
        duetos::fs::gpt::GptProbeAllBlockDevices();
        DUETOS_BOOT_SELFTEST(duetos::fs::gpt::GptSelfTest());
    }

    // virtio-blk IRQ-completion + multi-in-flight self-test. It
    // writes only to a disk whose sector 0 carries the scratch
    // marker (VirtioBlkSelfTestMayWrite); every other disk is only
    // read. Needs the scheduler (spawns worker lanes) + the
    // virtio-blk probe, both long since up. Quiet no-op without a
    // virtio-blk device or in polling mode.
    DUETOS_BOOT_SELFTEST(duetos::drivers::virtio::VirtioBlkSelfTest());

    // MSI-X table windows of every routed device must be reusable
    // (mm::MapMmioShared). Runs once net, xHCI, NVMe and virtio have all
    // bound, so it checks routed functions only and maps nothing new.
    DUETOS_BOOT_SELFTEST(duetos::drivers::pci::PciMsixMapSelfTest());

    // Crash-dump disk-persist self-test runs HERE — after NvmeInit,
    // AhciInit, AND GptSelfTest. It needs all three: the NVMe/AHCI
    // backends online, and the GPT disk registry populated (GptSelfTest
    // calls GptProbe, which is what GptFindCrashDumpRegion searches).
    // Run earlier (right after NvmeInit) it could only ever SKIP — the
    // GPT registry was empty so DumpReservedLba always returned 0, and
    // AHCI wasn't up yet. Here it can actually exercise the owned-region
    // write path on an installed disk that carries a crash-dump partition.
    if (!duetos::core::BootNoDiskWrite())
    {
        DUETOS_BOOT_SELFTEST(duetos::diag::minidump::DiskPersistSelfTest());
    }
    else
    {
        SerialWrite("[boot] no-disk-write=1 active — skipping minidump::DiskPersistSelfTest\n");
    }

    duetos::core::BootSlotCrashHookBeforeStorage(); // A/B test hook; no-op without the cmdline flag
    duetos::diag::BootStepMark("fat32");
    SerialWrite("[boot] Probing FAT32 on block devices.\n");
    {
        duetos::fs::SystemVolumeStoragePassScope storage_pass;
        duetos::fs::fat32::Fat32AllowBootOwnedSeed();
        duetos::fs::fat32::Fat32ProbeAllBlockDevices();
    }
    // A/B: charge this boot's attempt now that the ESP is mounted, before
    // the rest of boot (security state, registry, desktop, heartbeat) can
    // hang or panic a bad update. A death earlier in boot (PCI, GPU, USB,
    // audio, the storage drivers themselves) is counted by GRUB's grubenv
    // counter instead, which this charge folds in; see BootSlotChargeEarly.
    duetos::core::BootSlotChargeEarly();
    // POSIX open-file semantics for rename / unlink (fat32.h tracking).
    duetos::fs::RegisterFat32IdentityProbes();
    DUETOS_BOOT_SELFTEST(duetos::fs::fat32::Fat32SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::fat32::Fat32OwnershipSelfTest());
    // fs/fat32 fault domain self-registers via
    // KERNEL_INITCALL(Drivers, "fs/fat32.module", ...) in
    // `kernel/fs/fat32.cpp`.

    // exFAT write-path self-test. Unlike FAT32 (which uses the QEMU GPT
    // image), this builds a synthetic exFAT volume in a fresh RAM disk
    // and drives create/find/write/append/truncate end to end — the
    // boot wire-in for the exFAT write ops. Self-contained, so it runs
    // here next to FAT32 rather than waiting for the late exFAT disk
    // scan in the bringup tail.
    SerialWrite("[boot] exFAT write-path self-test (synthetic RAM volume).\n");
    DUETOS_BOOT_SELFTEST(duetos::fs::exfat::ExfatSelfTest());

    // ext4 read-path self-test. Like the exFAT one, builds a synthetic
    // ext4 volume in a fresh RAM disk (1 KiB blocks, one block group,
    // extent-mapped root dir + one small regular file) and drives the
    // read path end to end: probe → group-desc → root inode → root-dir
    // enumerate → find file → extent file read. Self-contained, so it
    // runs here next to FAT32/exFAT rather than waiting for the late
    // ext4 disk scan in the bringup tail.
    SerialWrite("[boot] ext4 read-path self-test (synthetic RAM volume).\n");
    DUETOS_BOOT_SELFTEST(duetos::fs::ext4::Ext4SelfTest());

    // NTFS read-path self-test. Builds a synthetic NTFS volume in a
    // fresh RAM disk (512-byte sectors, 1024-byte MFT records with the
    // USA fixup, a $Root record carrying a resident $I30 INDEX_ROOT
    // and one file record with resident $DATA) and drives the read
    // path end to end: probe → MFT-record read + USA fixup → root-dir
    // enumerate → find file → resolve $DATA → file read.
    SerialWrite("[boot] ntfs read-path self-test (synthetic RAM volume).\n");
    DUETOS_BOOT_SELFTEST(duetos::fs::ntfs::NtfsSelfTest());

    // Capture boot-sector (LBA 0/1) baselines and arm write-guard rules now
    // that every storage controller (virtio-blk, NVMe, AHCI) and boot-time
    // RAM-disk self-test has finished registering whole-disk handles.
    // RuntimeCheckerInit ran earlier (right after SyscallInit) before the
    // block layer existed, so this fills only the missing disk slots without
    // overwriting any existing baseline or downgrading write-guard mode.
    duetos::core::RuntimeCheckerCaptureMissingDiskBaselines();

    // X.509 certificate-chain verification self-test (HTTPS trust path):
    // embeds real OpenSSL-signed DER fixtures and proves the leaf->root
    // and leaf->intermediate->root paths verify TRUE while a tampered
    // signature, wrong hostname, expired window, and untrusted issuer
    // all verify FALSE. Pure compute over embedded data (no I/O).
    DUETOS_BOOT_SELFTEST_CI(duetos::net::x509::X509VerifySelfTest());
    // HTTP/1.1 client self-test (transport-abstracted): drives an
    // in-memory canned-response transport through the request engine
    // and asserts Content-Length + chunked decode, redirect chains,
    // the Set-Cookie hook, and hostile-input rejection.
    DUETOS_BOOT_SELFTEST(duetos::net::http::HttpSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::http::HttpPoolSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::ipv6::NetIpv6WireSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::NetAdvSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::smb2::Smb2SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::nfs::NfsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::net::nfs::NfsTransportSelfTest());
    // Cookie jar: Set-Cookie parse, domain/path/expiry/secure/host-only
    // matching, eviction, and same-name overwrite. In-memory only; disk
    // round-trip requires a live FAT32 volume (GAP'd from the self-test).
    DUETOS_BOOT_SELFTEST(duetos::net::CookieSelfTest());
    // TLS-over-transport driver: in-memory loopback handshake reaches
    // Established + app-data round-trips both directions.
    DUETOS_BOOT_SELFTEST_CI(duetos::net::tls::TlsSocketSelfTest());

    // Disk-installer layout-math self-test. Pure math (no block I/O,
    // no GPT writes), so cheap to run on every boot. A regression
    // here means the partition layout planner drifted — surfaces
    // immediately rather than waiting for an operator to type
    // `install <handle> INSTALL` on a real disk.
    DUETOS_BOOT_SELFTEST(duetos::fs::installer::InstallerSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::updater::UpdaterSelfTest());

    duetos::diag::BootStepMark("volumes-seal");
    // Auto-register every probed FAT32 volume in the mount registry
    // so `VfsMountResolve` (and therefore the file-routing layer)
    // sees them. The mount point matches the existing hardcoded
    // "/disk/<idx>" routing prefix — the longest-prefix resolver
    // produces the same routing decision the legacy parser made,
    // but now gated on actual mount-table entries.
    //
    // This loop runs once. A FAT volume that registers later (the
    // sysvol-settle task's late storage passes, or the exec tasks' own
    // probes) gets no /disk/N mount, so the publish flag below marks
    // "the loop is done", not "volume 0 is mounted". The exec tasks
    // check /disk/0 themselves after acquiring it.
    {
        char mp[16] = "/disk/0";
        for (duetos::u32 i = 0; i < duetos::fs::fat32::Fat32VolumeCount() && i < 10; ++i)
        {
            mp[6] = static_cast<char>('0' + i);
            mp[7] = '\0';
            (void)duetos::fs::VfsMount(mp, duetos::fs::FsType::Fat32, i);
        }
        __atomic_store_n(&g_boot_disk_mounts_published, true, __ATOMIC_RELEASE);
    }

    // Disk quotas saved on the system volume apply to what is mounted now and
    // to later mounts.
    duetos::fs::quota::QuotaPolicyLoad();

    // Now that FAT32 volumes are probed and mounted, load any guard
    // exceptions persisted to GUARD.DAT on the DuetOS-owned volume.
    // GuardInit ran long before FAT32 was available (it must be live
    // before any image loader runs), so this is the deferred second
    // pass that brings in the on-disk exceptions.
    SerialWrite("[boot] Loading guard disk exceptions.\n");
    duetos::security::GuardLoadDiskExceptions();

    // Sealing slice 4: unlock (or provision) the install root key on the
    // selected system volume and attach the durable auth store (AUTH.DUE).
    // After the probe-all pass that selected the volume; before the serial
    // pump and kbd-reader start, so a boot passphrase prompt owns COM1 and
    // the PS/2 ring. Failure is RAM-only, never a refused boot.
    SerialWrite("[boot] Attaching the sealed auth store.\n");
    duetos::security::SealBootAttach();

    SerialWrite("[boot] Cross-mount VfsResolve self-test.\n");
    DUETOS_BOOT_SELFTEST(duetos::fs::VfsResolveCrossMountSelfTest());

    // First Rust subsystem in the kernel — DuetFS v1 brings up the
    // project's native filesystem. DuetFsBoot creates a 256 KiB RAM-
    // backed volume, mkfs's it, seeds /etc/version, and registers it
    // in the VFS mount table at /duetfs. DuetFsSelfTest exercises the
    // full v1 surface (mkfs, create, write, read, mkdir, unlink,
    // truncate) on a SCRATCH image so the boot mount stays clean.
    SerialWrite("[boot] DuetFS bring-up.\n");
    duetos::fs::duetfs::DuetFsBoot();
    DUETOS_BOOT_SELFTEST(duetos::fs::duetfs::DuetFsSelfTest());

    // Optional DuetFS root-boot / pivot handoff (`root=duetfs` or
    // `root=/disks/duetfsN` on the kernel command line). Seeds the target root
    // layout idempotently and pivots the global `/` root onto that DuetFS
    // directory node while keeping kernel-embedded system prefixes reachable.
    {
        const char* cmdline = duetos::core::FindBootCmdline(0);
        duetos::u32 root_handle = duetos::fs::duetfs::kBootHandleSentinel;
        char root_mount[duetos::fs::duetfs::kDiskMountPathCap] = {};
        if (duetos::fs::duetfs::ResolveRootPivotTarget(cmdline, &root_handle, root_mount, sizeof(root_mount)))
        {
            const auto dev = duetos::fs::duetfs::DeviceForMountHandle(root_handle);
            if (dev.read != nullptr &&
                (!duetos::core::BootNoDiskWrite() || root_handle == duetos::fs::duetfs::kBootHandleSentinel))
            {
                duetos::fs::duetfs::SeedBootRootLayout(dev, "DuetOS v0 (DuetFS root)\n");
            }
            const duetos::fs::VfsNode pivot_node =
                duetos::fs::VfsResolve(duetos::fs::RamfsTrustedRoot(), root_mount, sizeof(root_mount));
            if (duetos::fs::VfsPivotGlobalRoot(pivot_node, /*allow_embedded_fallback=*/true))
            {
                SerialWrite("[duetfs/boot] pivoted global root to ");
                SerialWrite(root_mount);
                SerialWrite("\n");
            }
            else
            {
                duetos::core::Panic("duetfs/boot", "root=duetfs VfsPivotGlobalRoot failed");
            }
        }
    }

    SerialWrite("[boot] Routing Win32 file syscalls through FAT32.\n");
    DUETOS_BOOT_SELFTEST(duetos::fs::routing::SelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::routing::RamVolFdSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::routing::NtfsFdSelfTest());

    // Notes save/load round-trip — runs here (post-FAT32-probe) so
    // the SKIP path stays only "no FAT32 volume" rather than "Notes
    // ran before storage was up". Skipped silently if NOTES.TXT
    // pre-exists on the boot image or `no-disk-write=1` / `hw-safe=1`.
    if (!duetos::core::BootNoDiskWrite())
    {
        DUETOS_BOOT_SELFTEST(duetos::apps::notes::NotesPersistSelfTest());
        DUETOS_BOOT_SELFTEST(duetos::apps::screenshot::ScreenshotSelfTest());
        DUETOS_BOOT_SELFTEST(duetos::apps::trash::TrashSelfTest());
    }
    else
    {
        SerialWrite("[boot] no-disk-write=1 active — skipping FAT32 write self-tests (chrome-only screenshot)\n");
        DUETOS_BOOT_SELFTEST(duetos::apps::screenshot::ScreenshotSelfTest());
    }

    // FAT32 is online. Promote the Files app's default view from
    // RAM to DISK so the first time a user clicks Start -> FILES
    // they see what's actually on the volume (notes / screenshots
    // / logs) rather than the read-only ramfs tree. The user can
    // still toggle back with M (memory).
    duetos::apps::files::FilesPromoteToDisk();

    // The Calendar table is per user (CALENDAR/<64 hex>.TXT): there is no
    // desktop session yet, so it is loaded when the login gate hands the
    // desktop to a session (login.cpp HandDesktopTo), not here.

    if (!duetos::core::BootNoDiskWrite())
    {
        // Install the FAT32 file sink — replaces the early tmpfs
        // sink (single-slot API). The tmpfs `/tmp/boot.log`
        // captured the early-boot lines; from here on, every
        // Info+ log entry goes to `KERNEL.LOG` on the FAT32 root.
        // Non-fatal if FAT32 is unavailable — Install logs and
        // returns.
        duetos::core::KlogPersistInstall();
        DUETOS_BOOT_SELFTEST(duetos::core::KlogPersistSelfTest());

        // Install the FAT32 sink for the fix journal — KERNEL.FIX on
        // the root volume. Same install-after-FAT32 contract as klog;
        // the rotation policy ages the prior session's KERNEL.FIX into
        // KERNEL.F0..F<N-1> so a reviewer can pull gaps from previous
        // boots too.
        duetos::diag::FixJournalPersistInstall();
        DUETOS_BOOT_SELFTEST(duetos::diag::FixJournalPersistSelfTest());

        // KPath FAT32 sink — KERNEL.KPATH.TSV. Pairs with the fix-
        // journal sink (same FAT32 volume, same install-after-mount
        // ordering). Lets the offline diff tool
        // `tools/test/kpath-coverage.sh` compare coverage across runs.
        duetos::diag::KPathPersistInstall();
    }

    // Cross-boot introspection: load the prior boot's journal
    // (KERNEL.F0, which the persist install just rotated into
    // place) into a small in-RAM digest. Subsequent calls to
    // IntrospectComputeAndLog diff the digest against the current
    // ring and emit a `[introspect] new=N persistent=P resolved=R`
    // line. The selftest is observation-only; safe pre-flight if
    // KERNEL.F0 doesn't exist yet (first boot).
    duetos::diag::introspect::LoadPriorDigest();
    DUETOS_BOOT_SELFTEST(duetos::diag::introspect::IntrospectSelfTest());

    // Cross-subsystem self-portrait + causal-chain self-test. Pure
    // observation: snapshots the kernel state via every existing
    // public stats accessor, exercises a CausalRecord round-trip,
    // and asserts the resulting struct's arithmetic is coherent.
    // Runs after the introspect selftest so the SelfPortrait's
    // `introspect_*` fields have a populated source to copy.
    DUETOS_BOOT_SELFTEST(duetos::diag::selfthink::SelfthinkSelfTest());

    // Autonomic feedback evaluator. Exercises the pre/post
    // classification switch over every AutoAction enum value.
    // Pure observation; does not enqueue or fire any actuator.
    DUETOS_BOOT_SELFTEST(duetos::env::feedback::SelfTest());

    // Rolling-baseline per-metric anomaly detector. Pushes a
    // controlled inlier sample run + asserts the classifier's
    // mean is not flagged. Reuses the FreeFrames metric channel;
    // subsequent kselfthink ticks continue feeding it normally.
    DUETOS_BOOT_SELFTEST(duetos::diag::selfthink::baselines::SelfTest());

    // Tier-1 selfthink persistence. Reads the prior boot's
    // KERNEL.THK into the in-RAM prior buffer (best-effort —
    // first boot has no prior file), then truncates KERNEL.THK
    // so the kselfthink periodic flush starts from a known
    // empty canvas. Safe pre-flight if no FAT32 volume is
    // mounted (the prior buffer stays empty + flush no-ops).
    DUETOS_BOOT_SELFTEST(duetos::diag::selfthink::persist::SelfTest());
    duetos::diag::selfthink::persist::Install();

    // Narrative writer selftest. Pure formatter exercise — injects
    // a synthetic Worsened entry and asserts the highlight picker
    // selects it. No actual narrative is written to the console
    // (the live `selfthink why` command does that on demand).
    DUETOS_BOOT_SELFTEST(duetos::diag::selfthink::narrative::SelfTest());

    // Session restore: read SESSION.CFG and apply the saved
    // theme + per-app window positions. No-op on first boot
    // (file doesn't exist) or if FAT32 isn't mounted.
    // SessionRestoreSelfTest exercises the parse path in
    // memory without touching the on-disk config.
    //
    // Diagnostic sentinels between each post-selftest step localise
    // intermittent boot-tail hangs uncovered by PR #336's CI un-skip
    // (kboot ticks_in_run=101 soft-lockup before bringup-complete on
    // ~50% of bringup smoke runs; the last `[bringup-tail] X done`
    // line in the smoke log identifies which step wedged). Cheap
    // (one SerialWrite per step) and leave them in — see CLAUDE.md
    // "Diagnostic Logging — Keep It, Gate It, Probe It".
    DUETOS_BOOT_SELFTEST(duetos::core::SessionRestoreSelfTest());
    duetos::core::SessionRestoreApply();
    SerialWrite("[bringup-tail] session-restore done\n");

    // Win32 registry hive: replay any sidecar values the previous
    // boot wrote (NtSetValueKey / NtDeleteValueKey targets land in
    // REGISTRY.HIV and are restored here). Self-test runs first so
    // a regression surfaces before the live load mutates the pool.
    // With no FAT32 volume 0 the hive lives on the DuetFS system volume
    // (OD-15); its store is registered first so the self-test and load see it.
    duetos::subsystems::win32::registry::RegistryHiveSetSystemStore(
        &duetos::subsystems::win32::registry::RegistryHiveResolveDuetFsSystemStore);
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::registry::RegistryHiveSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::registry::RegistryWatchSelfTest());
    duetos::subsystems::win32::registry::RegistryHiveLoad();
    duetos::subsystems::win32::registry::RegistryHiveStartLazyWriter();
    SerialWrite("[bringup-tail] registry-hive done\n");

    // /APPS shortcut enumeration. Creates the directory + a
    // SAMPLE.MNF seed on first boot so the user has a working
    // template to copy. Each *.MNF file becomes an extra entry
    // in the Start menu, dispatched through ThemeRole.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::StartMenuAppsSelfTest());
    duetos::drivers::video::StartMenuAppsScan();
    SerialWrite("[bringup-tail] start-menu-apps done\n");

    SerialWrite("[boot] Probing read-only FS shells (ext4 / NTFS / exFAT).\n");
    duetos::fs::ext4::Ext4ScanAll();
    SerialWrite("[bringup-tail] ext4-scan done\n");
    duetos::fs::ntfs::NtfsScanAll();
    SerialWrite("[bringup-tail] ntfs-scan done\n");
    duetos::fs::exfat::ExfatScanAll();
    SerialWrite("[bringup-tail] exfat-scan done\n");

    // Auto-register every probed exFAT volume in the mount registry, at
    // "/disk/exfat<idx>" so it can't collide with the FAT32 "/disk/<idx>"
    // mounts above. Read-only tier — see fs/exfat.h / fs/mount.cpp
    // (VfsBackend::Exfat has no write arm). ExfatScanAll (just above)
    // already ran the ownership gate: ExfatProbe only adds a volume to
    // the registry ExfatVolumeByIndex serves when it carries the
    // DuetOS-ownership marker (ExfatVolumeIsDuetOsOwned); a foreign
    // exFAT volume never reaches ExfatVolumeCount(), so this loop mounts
    // strictly the subset of probed volumes the ownership registry has
    // already admitted — it does not re-check or relax that gate.
    //
    // `VfsMount` rejects a literal `block_handle == 0` for every
    // non-Ram backend, which would silently drop the always-present
    // first exFAT volume (registry index 0) — `ExfatLookup` (fs/mount.cpp)
    // decodes the mount handle back to the true index, so the +1 here
    // must match.
    {
        char mp[24] = "/disk/exfat0";
        for (duetos::u32 i = 0; i < duetos::fs::exfat::ExfatVolumeCount() && i < 10; ++i)
        {
            mp[11] = static_cast<char>('0' + i);
            mp[12] = '\0';
            (void)duetos::fs::VfsMount(mp, duetos::fs::FsType::Exfat, i + 1);
        }
    }
    SerialWrite("[bringup-tail] exfat-automount done\n");

    // Steady-state begins here. Arm the heartbeat-cadence fix-journal
    // persist now — deferring it past the boot self-test storm avoids
    // a measured ~1 s full-core CPU spike from repeated KERNEL.FIX
    // rewrites colliding with the storage self-tests.
    if (!duetos::core::BootNoDiskWrite())
    {
        duetos::diag::FixJournalPersistEnablePeriodic();
        SerialWrite("[bringup-tail] fix-journal-periodic armed\n");
    }

    if (duetos::core::BootIsHwProbe())
    {
        auto write_dec = [](duetos::u64 v)
        {
            char buf[24];
            duetos::u32 pos = sizeof(buf);
            buf[--pos] = '\0';
            if (v == 0ULL)
            {
                buf[--pos] = '0';
            }
            while (v != 0ULL && pos > 0)
            {
                buf[--pos] = static_cast<char>('0' + (v % 10ULL));
                v /= 10ULL;
            }
            SerialWrite(&buf[pos]);
        };
        const auto& cpu = duetos::arch::CpuInfoGet();
        const auto fb = duetos::drivers::video::FramebufferGet();
        const auto iommu_vendor = duetos::drivers::iommu::IommuDetectedVendor();
        const char* iommu_vstr = "none";
        switch (iommu_vendor)
        {
        case duetos::drivers::iommu::IommuVendor::Intel:
            iommu_vstr = "intel-vtd";
            break;
        case duetos::drivers::iommu::IommuVendor::Amd:
            iommu_vstr = "amd-vi";
            break;
        case duetos::drivers::iommu::IommuVendor::Both:
            iommu_vstr = "both";
            break;
        case duetos::drivers::iommu::IommuVendor::None:
            iommu_vstr = "none";
            break;
        }
        SerialWrite("[hw-probe] cpu_vendor=");
        SerialWrite(cpu.vendor[0] != '\0' ? cpu.vendor : "unknown");
        SerialWrite(" phys_bits=");
        write_dec(cpu.max_phys_addr_bits);
        SerialWrite(" inv_tsc=");
        SerialWrite(cpu.invariant_tsc ? "1" : "0");
        SerialWrite(" pci=");
        write_dec(duetos::drivers::pci::PciDeviceCount());
        SerialWrite(" smbus_i2c=");
        write_dec(duetos::drivers::pci::SmbusI2cControllerCount());
        SerialWrite(" gpu=");
        write_dec(duetos::drivers::gpu::GpuCount());
        SerialWrite(" nic=");
        write_dec(duetos::drivers::net::NicCount());
        SerialWrite(" fb=");
        if (duetos::drivers::video::FramebufferAvailable())
        {
            write_dec(fb.width);
            SerialWrite("x");
            write_dec(fb.height);
            SerialWrite("x");
            write_dec(fb.bpp);
            SerialWrite("@");
            SerialWriteHex(fb.phys);
        }
        else
        {
            SerialWrite("none");
        }
        SerialWrite(" iommu=");
        SerialWrite(iommu_vstr);
        SerialWrite(":");
        SerialWrite(duetos::drivers::iommu::IommuPolicyModeName(duetos::drivers::iommu::IommuGetPolicyMode()));
        SerialWrite(" safe=");
        SerialWrite(duetos::core::BootIsSafeMode() ? "1" : "0");
        SerialWrite(" no_disk_write=");
        SerialWrite(duetos::core::BootNoDiskWrite() ? "1" : "0");
        SerialWrite("\n");
    }

    // Metrics checkpoint: everything above is bringup overhead; what
    // the system consumes from here on is steady-state.
    KLOG_METRICS("boot", "bringup-complete");
    SerialWrite("[bringup-tail] post-metrics\n");

    // Registered in BootBringupKernelServices; they have been firing since.
    duetos::time::CyclicSelfTestFinish();

    // Late-boot introspection pass: by now all the boot-time gaps
    // have fired into the in-RAM ring, so the diff against the
    // prior-boot digest (loaded earlier from KERNEL.F0) shows a
    // meaningful new/persistent/resolved split. The early pass at
    // PersistInstall time only sees the selftest records — this
    // pass is the one operators (and chain-fix-boots driven CI)
    // will actually grep for.
    duetos::diag::introspect::IntrospectComputeAndLog();

    // Storage that registers after the FAT32 probe above (late controllers,
    // a re-attached NVMe / AHCI disk, a USB stick) still reaches the storage
    // stack: one late pass now, then the "sysvol-settle" task repeats it every
    // 0.5 s until 30 s after the last block registration (at most 5 min), then
    // freezes new-volume selection and keeps GPT / FAT32-probing every later
    // registry change (fs/system_volume.h).
    duetos::fs::SystemVolumeSettleStart();

    // Sanity-check the tmpfs log sink — by now enough Info+ lines
    // have fired that /tmp/boot.log should be at its 512-byte cap.
    {
        const char* bytes = nullptr;
        duetos::u32 len = 0;
        if (duetos::fs::TmpFsRead("boot.log", &bytes, &len))
        {
            duetos::core::LogWithValue(duetos::core::LogLevel::Info, "core/klog", "/tmp/boot.log size (bytes)", len);
        }
        else
        {
            duetos::core::Log(duetos::core::LogLevel::Warn, "core/klog", "/tmp/boot.log not present");
        }
    }

    // `mmio-restart-probe=1` (QEMU smoke only): restart every BAR-owning
    // driver domain and require a flat MMIO arena cursor. Last in device
    // bring-up: every driver has run its first init, the framebuffer is
    // up, and this thread is a scheduler task (the storage drivers take
    // sleeping mutexes).
    duetos::security::MmioRestartProbe();
}

// Deferred runner for the `peexec=<FATPATH>` test cmdline. Storage
// (nvme/ahci) enumerates asynchronously AFTER BootBringupDesktop
// returns, so the path is captured here and this task — spawned via
// SchedCreate so it runs concurrently without blocking boot — polls
// for the FAT volume (force-probing each poll), then loads + spawns
// the staged .exe via SpawnPeFile. Output lands on [peexec] /
// [pe-load] / [dll-load]. Test-only; g_peexec_path is written once at
// boot before the task is created.
namespace
{
using duetos::arch::SerialWrite;
using duetos::arch::SerialWriteHex;
char g_peexec_path[128] = {0};
char g_peexec_args[256] = {0};
char g_peexec_cmdline[384] = {0};
constinit bool g_jit_enabled = false;
constinit bool g_steam_shim_enabled = false;

bool PrepareEnableJitWx(duetos::core::Process* child, void*)
{
    if (child == nullptr)
        return false;
    child->jit_wx_enabled = true;
    {
        duetos::arch::SerialLineGuard guard;
        SerialWrite("[jit] temporal-W^X enabled pid=");
        SerialWriteHex(child->pid);
        SerialWrite("\n");
    }
    return true;
}

// Bounded readiness wait shared by PeexecDeferredTask and ElfexecDeferredTask
// (deferred-task context only: it sleeps). `tag` is the klog subsystem.
// Returns Fat32Volume(0), which is null only when the bound ran out with no
// FAT volume at all.
//
// Ready means all three of: BootBringupDevices has finished its one-shot
// /disk/N mount loop (g_boot_disk_mounts_published, acquire load), FAT volume
// 0 exists (late block devices are re-probed while it does not), and /tmp is
// the RamVol mount. The spawned image resolves its paths through those
// mounts. With the disk already probed this adds at most one poll period
// after the mount loop.
//
// The mount loop never runs again, so a volume 0 that registers after it
// (the sysvol-settle task's late passes, or the re-probe below) is never
// mounted at /disk/0. Waiting for that mount would only stall, so /disk/0 is
// checked once after the ready point: a mismatch WARNs and we go ahead. A
// timeout of the bound itself also WARNs. Neither path is silent.
//
// Data race: VfsMountResolve reads the mount table without a lock, so it is
// called only after the acquire load has seen the flag. That load makes every
// VfsMount the boot thread issued before the release store (/tmp, /disk/N)
// happen-before our reads, and nothing on the boot path rewrites those
// entries afterwards. Slots that later boot-thread mounts fill (DuetFS,
// /disk/exfatN) can still be written while we scan them. The table is static
// storage, so there is no use-after-free, but that overlap stays a formal
// race until the mount table itself takes a lock.
const duetos::fs::fat32::Volume* WaitForBootExecMounts(const char* tag)
{
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = nullptr;
    const char* missing = "disk mount loop not finished";
    for (duetos::u32 tries = 0; tries < 1800; ++tries) // ~180 s @ 100 ms
    {
        v = fat::Fat32Volume(0);
        if (v == nullptr)
        {
            // Serialised with the boot probe and the settle task (GptProbe
            // static scratch; fs/system_volume.h).
            duetos::fs::SystemVolumeStorageProbeAll();
            v = fat::Fat32Volume(0);
        }
        if (__atomic_load_n(&g_boot_disk_mounts_published, __ATOMIC_ACQUIRE))
        {
            const char* sub = nullptr;
            const auto* m_tmp = duetos::fs::VfsMountResolve("/tmp", &sub);
            if (m_tmp == nullptr || m_tmp->fs_type != duetos::fs::FsType::RamVol)
            {
                missing = "/tmp is not the RamVol mount";
            }
            else if (v == nullptr)
            {
                missing = "no FAT volume 0";
            }
            else
            {
                const auto* m_disk = duetos::fs::VfsMountResolve("/disk/0", &sub);
                if (m_disk == nullptr || m_disk->fs_type != duetos::fs::FsType::Fat32 ||
                    fat::Fat32Volume(m_disk->block_handle) != v)
                {
                    KLOG_WARN(tag, "/disk/0 is not FAT volume 0 (volume came after the mount loop); going ahead");
                }
                return v;
            }
        }
        duetos::sched::SchedSleepTicks(10); // ~100 ms; yields so storage can come online
    }
    KLOG_WARN_S(tag, "boot mount wait timed out after ~180 s; going ahead", "missing", missing);
    return v;
}

void PeexecDeferredTask(void*)
{
    namespace fat = duetos::fs::fat32;
    const fat::Volume* const v = WaitForBootExecMounts("peexec");
    if (v == nullptr)
    {
        SerialWrite("[peexec] FAIL: timed out waiting for a FAT volume\n");
        return;
    }
    // The file may live on any mounted FAT volume — Fat32Volume(0) is
    // whichever probed first, not necessarily the one carrying the
    // staged .exe. Scan EVERY mounted volume (re-probing late-arriving
    // block devices) to find the file, then hand it to SpawnPeFromFat32
    // which buffers <= 16 MiB in RAM or streams > 16 MiB (up to 512 MiB,
    // e.g. 150 MiB Godot self-contained binaries) directly from FAT32
    // into user frames with <320 KiB peak kheap.
    bool found = false;
    duetos::u64 file_bytes = 0;
    // Which volume the image actually came off. The scan below tries
    // every mounted FAT volume, and the winner is the one whose
    // directory a side-by-side DLL has to be looked up in — searching
    // volume 0 unconditionally would look in the wrong place.
    duetos::u32 peexec_volume = 0;
    duetos::u64 peexec_mount = 0; // and which mount of it
    for (duetos::u32 attempt = 0; attempt < 12 && !found; ++attempt)
    {
        const duetos::u32 vc = fat::Fat32VolumeCount();
        for (duetos::u32 vi = 0; vi < vc; ++vi)
        {
            const fat::Volume* vol = fat::Fat32Volume(vi);
            if (vol == nullptr)
            {
                continue;
            }
            fat::DirEntry entry{};
            if (!fat::Fat32LookupPath(vol, g_peexec_path, &entry))
            {
                continue;
            }
            if ((entry.attributes & 0x10) != 0)
            {
                SerialWrite("[peexec] FAIL: path is a directory\n");
                return;
            }
            if (entry.size_bytes == 0 || entry.size_bytes > duetos::core::kSpawnPeMaxFileBytes)
            {
                SerialWrite("[peexec] FAIL: file too large (>512 MiB) or empty\n");
                return;
            }
            file_bytes = entry.size_bytes;
            peexec_volume = vi;
            peexec_mount = entry.mount_incarnation;
            found = true;
            break;
        }
        if (!found)
        {
            // Re-probe (a late-mounting volume may succeed on the next pass)
            // and back off briefly.
            {
                duetos::fs::SystemVolumeStoragePassScope storage_pass; // one storage pass at a time
                const duetos::u32 bdc2 = duetos::drivers::storage::BlockDeviceCount();
                for (duetos::u32 h = 0; h < bdc2; ++h)
                {
                    (void)fat::Fat32Probe(h, nullptr);
                }
            }
            duetos::sched::SchedSleepTicks(10);
        }
    }
    if (!found)
    {
        SerialWrite("[peexec] FAIL: file not found / unreadable on any FAT volume\n");
        return;
    }
    {
        duetos::arch::SerialLineGuard line;
        SerialWrite("[peexec] read bytes=");
        SerialWriteHex(file_bytes);
        SerialWrite("\n");
    }
    // Pass the on-disk origin so DLLs shipped beside the .exe resolve.
    const char* opt_cmdline = (g_peexec_cmdline[0] != '\0') ? g_peexec_cmdline : nullptr;
    // Unauthenticated volume content: the user-launch profile (caps AND grant
    // ceiling) in the sandbox namespace, as the PEEXEC shell command and the
    // Start menu launch it. NEVER CapSetTrusted() / RamfsTrustedRoot() here
    // (tools/test/check-pe-compat-disk-row.sh). jit=1 adds only kCapJitCode.
    duetos::core::CapSet spawn_caps = duetos::core::CapSetUserLaunch();
    duetos::core::SpawnPrepareCallback prepare_cb = nullptr;
    if (g_jit_enabled)
    {
        duetos::core::CapSetAdd(spawn_caps, duetos::core::kCapJitCode);
        prepare_cb = &PrepareEnableJitWx;
    }
    else
    {
        duetos::core::CapSetRemove(spawn_caps, duetos::core::kCapJitCode);
    }
    const auto pid =
        duetos::core::SpawnPeFromFat32(g_peexec_path, peexec_volume, g_peexec_path, peexec_mount, spawn_caps,
                                       duetos::fs::RamfsSandboxRoot(), duetos::mm::kFrameBudgetTrusted,
                                       duetos::core::kTickBudgetTrusted, spawn_caps, prepare_cb, nullptr, opt_cmdline);
    SerialWrite("[peexec] spawn pid=");
    SerialWriteHex(pid);
    SerialWrite(pid != 0 ? "  spawned (see [pe-load]/[dll-load] for import resolution)\n"
                         : "  FAIL: SpawnPeFromFat32 returned 0 (load/import error)\n");
}

char g_elfexec_path[256] = {0};
char g_elfexec_args[512] = {0};

duetos::u32 SplitElfexecArgs(char* mutable_args, const char* exec_path, const char** out_argv, duetos::u32 max_argv)
{
    if (out_argv == nullptr || max_argv == 0)
        return 0;
    duetos::u32 argc = 0;
    out_argv[argc++] = exec_path;
    if (mutable_args == nullptr)
        return argc;

    char* p = mutable_args;
    while (*p != '\0' && argc < max_argv)
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0')
            break;
        char* dst = p;
        out_argv[argc++] = dst;
        char quote = '\0';
        while (*p != '\0')
        {
            if (quote == '\0')
            {
                if (*p == ' ' || *p == '\t')
                {
                    ++p;
                    break;
                }
                if (*p == '"' || *p == '\'')
                {
                    quote = *p++;
                    continue;
                }
                if (*p == '\\' && p[1] != '\0')
                    ++p;
                *dst++ = *p++;
            }
            else
            {
                if (*p == quote)
                {
                    quote = '\0';
                    ++p;
                    continue;
                }
                if (quote == '"' && *p == '\\' && p[1] != '\0')
                    ++p;
                *dst++ = *p++;
            }
        }
        *dst = '\0';
    }
    return argc;
}

void ElfexecDeferredTask(void*)
{
    namespace fat = duetos::fs::fat32;
    // Same bounded readiness wait as PeexecDeferredTask. The read loop below
    // re-probes and reports its own failure, so a null volume 0 still goes on.
    (void)WaitForBootExecMounts("elfexec");

    constexpr duetos::u64 kElfExecMaxBytes = 64u << 20; // 64 MiB
    duetos::u8* elfexec_buf = nullptr;
    duetos::u64 elfexec_cap = 0;
    duetos::i64 rn = 0;

    // Strip optional leading "/", "/fat/", or "/disk/0/" for FAT32 lookup.
    const char* fat_leaf = g_elfexec_path;
    if (fat_leaf[0] == '/' && fat_leaf[1] == 'f' && fat_leaf[2] == 'a' && fat_leaf[3] == 't' && fat_leaf[4] == '/')
        fat_leaf += 5;
    else if (fat_leaf[0] == '/' && fat_leaf[1] == 'd' && fat_leaf[2] == 'i' && fat_leaf[3] == 's' &&
             fat_leaf[4] == 'k' && fat_leaf[5] == '/' && fat_leaf[6] == '0' && fat_leaf[7] == '/')
        fat_leaf += 8;
    while (*fat_leaf == '/')
        ++fat_leaf;

    for (duetos::u32 attempt = 0; attempt < 12 && rn <= 0; ++attempt)
    {
        const duetos::u32 vc = fat::Fat32VolumeCount();
        for (duetos::u32 vi = 0; vi < vc; ++vi)
        {
            const fat::Volume* vol = fat::Fat32Volume(vi);
            if (vol == nullptr)
                continue;
            fat::DirEntry entry;
            if (!fat::Fat32LookupPath(vol, fat_leaf, &entry))
                continue;
            if ((entry.attributes & 0x10) != 0)
                continue;
            if (elfexec_buf == nullptr)
            {
                if (entry.size_bytes == 0 || entry.size_bytes > kElfExecMaxBytes)
                {
                    SerialWrite("[elfexec] FAIL: file too large (>64 MiB) or empty\n");
                    return;
                }
                elfexec_buf = static_cast<duetos::u8*>(duetos::mm::KMalloc(entry.size_bytes));
                if (elfexec_buf == nullptr)
                {
                    SerialWrite("[elfexec] FAIL: KMalloc for read buffer failed (OOM)\n");
                    return;
                }
                elfexec_cap = entry.size_bytes;
            }
            const duetos::i64 got = fat::Fat32ReadFile(vol, &entry, elfexec_buf, elfexec_cap);
            if (got > 0 && static_cast<duetos::u64>(got) >= entry.size_bytes)
            {
                rn = got;
                break;
            }
        }
        if (rn <= 0)
        {
            // Fall back to embedded ramfs if present (e.g. /bin/...). This only
            // reads compiled-in bytes; the spawn below stays least-privilege.
            const auto* rn_node =
                duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), g_elfexec_path, sizeof(g_elfexec_path));
            if (rn_node != nullptr && !duetos::fs::RamfsIsDir(rn_node))
            {
                const duetos::u64 rsz = duetos::fs::RamfsFileSize(rn_node);
                if (rsz > 0 && rsz <= kElfExecMaxBytes)
                {
                    if (elfexec_buf != nullptr)
                    {
                        duetos::mm::KFree(elfexec_buf);
                        elfexec_buf = nullptr;
                    }
                    elfexec_buf = static_cast<duetos::u8*>(duetos::mm::KMalloc(rsz));
                    if (elfexec_buf != nullptr)
                    {
                        const duetos::u64 copied = duetos::fs::RamfsCopyFileBytes(rn_node, 0, elfexec_buf, rsz);
                        if (copied == rsz)
                        {
                            rn = static_cast<duetos::i64>(copied);
                            break;
                        }
                    }
                }
            }
            {
                duetos::fs::SystemVolumeStoragePassScope storage_pass; // one storage pass at a time
                const duetos::u32 bdc2 = duetos::drivers::storage::BlockDeviceCount();
                for (duetos::u32 h = 0; h < bdc2; ++h)
                    (void)fat::Fat32Probe(h, nullptr);
            }
            duetos::sched::SchedSleepTicks(10);
        }
    }

    if (rn <= 0)
    {
        if (elfexec_buf != nullptr)
            duetos::mm::KFree(elfexec_buf);
        SerialWrite("[elfexec] FAIL: file not found / unreadable on FAT32 or ramfs\n");
        return;
    }

    SerialWrite("[elfexec] read bytes=");
    SerialWriteHex(static_cast<duetos::u64>(rn));
    SerialWrite("\n");

    char exec_path[256] = {0};
    duetos::u32 ep = 0;
    if (g_elfexec_path[0] != '/')
        exec_path[ep++] = '/';
    for (duetos::u32 i = 0; g_elfexec_path[i] != '\0' && ep + 1 < sizeof(exec_path); ++i)
        exec_path[ep++] = g_elfexec_path[i];
    exec_path[ep] = '\0';

    char args_copy[sizeof(g_elfexec_args)] = {0};
    for (duetos::u32 i = 0; i < sizeof(args_copy) - 1 && g_elfexec_args[i] != '\0'; ++i)
        args_copy[i] = g_elfexec_args[i];
    const char* argv_ptrs[32]{};
    const duetos::u32 argc = SplitElfexecArgs(args_copy, exec_path, argv_ptrs, 32);

    // Unauthenticated volume content: the user-launch profile (caps AND grant
    // ceiling), never CapSetTrusted() (tools/test/check-pe-compat-disk-row.sh).
    // jit=1 adds only kCapJitCode.
    // GAP: the namespace stays the boot one (RamfsTrustedRoot below), a
    // deliberate trade-off. A dynamic ELF's PT_INTERP loader, its libraries and
    // dlopen() plugins live on the staged /disk/0 tree, which the sandbox root
    // does not graft (VfsMountVisibleFromRoot), and SpawnElfLinux reads
    // PT_INTERP through the RamfsNode* root before the Process exists, so with
    // RamfsSandboxRoot() every dynamic ELF fails to spawn ("PT_INTERP not
    // found"; tools/test/linux-dyn-smoke.sh). Without kCapFsWrite the image can
    // read that namespace but not change it, and the runner only runs in a
    // debug kernel under an emulator (core/boot_exec_gate.h). Roadmap:
    // "elfexec= boot runner - confined namespace for dynamic ELFs" (read-only
    // loader/library graft or a per-runner namespace).
    // Frame budget: kFrameBudgetTrusted, as the LINUXEXEC shell twin uses for
    // dynamic ELFs; it is a resource limit, not authority.
    duetos::core::CapSet spawn_caps = duetos::core::CapSetUserLaunch();
    duetos::core::SpawnPrepareCallback prepare_cb = nullptr;
    if (g_jit_enabled)
    {
        duetos::core::CapSetAdd(spawn_caps, duetos::core::kCapJitCode);
        prepare_cb = &PrepareEnableJitWx;
    }
    else
    {
        duetos::core::CapSetRemove(spawn_caps, duetos::core::kCapJitCode);
    }
    const auto pid = duetos::core::SpawnElfLinux(exec_path, elfexec_buf, static_cast<duetos::u64>(rn), spawn_caps,
                                                 duetos::fs::RamfsTrustedRoot(), duetos::mm::kFrameBudgetTrusted,
                                                 duetos::core::kTickBudgetTrusted, spawn_caps, exec_path, argv_ptrs,
                                                 static_cast<duetos::u64>(argc), nullptr, 0, prepare_cb, nullptr);
    duetos::mm::KFree(elfexec_buf);
    SerialWrite("[elfexec] spawn pid=");
    SerialWriteHex(pid);
    SerialWrite(pid != 0 ? "  spawned\n" : "  FAIL: SpawnElfLinux returned 0\n");
}
} // namespace

// Desktop / Phase::Drivers bring-up: framebuffer + chrome
// font, theme selection from cmdline, the theme_chrome
// helper + ~20 app windows (calculator, notes, taskman,
// files, clock, gfxdemo, settings, imageview, about, help,
// browser, calendar, notify-center, sysmon, hexview,
// charmap, terminal, ...), taskbar/console wiring, the
// boot-slot + smoke-profile + boot-mode (tty/desktop)
// selection, and the login gate. Every local it builds
// (theme0, theme_chrome, the WindowChrome objects + window
// handles, want_tty, autologin, demo_calendar, cmdline) is
// consumed within this block — none cross back into
// kernel_main, so this is pure code motion. multiboot_info
// is the only input (FramebufferInit + FindBootCmdline);
// the boot task lambdas downstream re-derive cmdline via
// the cached FindBootCmdline.
void BootBringupDesktop(duetos::uptr multiboot_info)
{
    using namespace duetos::arch;
    using namespace duetos::mm;

    // Phase::Drivers — framebuffer is the only "driver" with a
    // self-test that fits the registry shape today; PCI/NVMe/USB
    // self-tests are inline checks rather than separately-named
    // SelfTest functions. (A1-followup, 2026-04-28.)
    duetos::diag::BootStepMark("framebuffer-splash");
    SerialWrite("[boot] Bringing up framebuffer (if present).\n");
    duetos::drivers::video::FramebufferInit(multiboot_info);
    // Initialise the DPMS bookkeeper (record state = On, no driver
    // hook). Settings shutdown/reboot transition to Off before the
    // firmware-level shutdown, so any on-screen state matches the
    // power request.
    duetos::drivers::gpu::DpmsInit();
    // Pass B — boot splash. SplashInit paints the wallpaper backdrop with
    // the centred Duet mark and an empty progress bar. Every milestone
    // below fires SplashAdvancePhase, which moves the bar one step and
    // names the phase in a caption under it. SplashDismiss repaints the
    // bare wallpaper before the login gate paints its own surface.
    duetos::drivers::video::SplashInit();
    duetos::drivers::video::SplashAdvancePhase("framebuffer up");
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Drivers, "framebuffer-selftest",
                                              []()
                                              {
                                                  duetos::drivers::video::FramebufferSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Drivers, "ttf-selftest",
                                              []()
                                              {
                                                  duetos::drivers::video::TtfSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Drivers, "ttf-raster-selftest",
                                              []()
                                              {
                                                  duetos::drivers::video::TtfRasterSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Drivers, "svg-selftest",
                                              []()
                                              {
                                                  duetos::drivers::video::SvgSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    // Load the embedded chrome font (Liberation Sans Regular, SIL OFL
    // 1.1) and register it for the TTF dispatch path. Once registered,
    // the 5 Duet-family themes' window-title paint stops falling back
    // to the bitmap font and renders via the slice-4 rasterizer.
    duetos::core::InitcallRegisterOrPanic(
        duetos::core::Phase::Drivers, "chrome-font-load",
        []()
        {
            const auto* bytes = duetos::drivers::video::generated::kBinChromeFontBytes;
            const auto size = static_cast<duetos::u32>(sizeof(duetos::drivers::video::generated::kBinChromeFontBytes));
            auto r = duetos::drivers::video::TtfLoad(bytes, size);
            if (r.has_value())
            {
                g_chrome_font_storage = r.value();
                duetos::drivers::video::TtfChromeFontSet(&g_chrome_font_storage);
                duetos::arch::SerialWrite("[boot] chrome font (Liberation Sans) loaded + registered\n");
            }
            else
            {
                duetos::arch::SerialWrite("[boot] chrome font load FAILED — staying on bitmap fallback\n");
            }
            return duetos::core::Result<void>{};
        });
    // Pass C — load Liberation Sans Bold for the chrome bold weight.
    // When ChromeTextDraw(role, ..., ChromeTextWeight::Bold) fires on a
    // TTF theme, the dispatcher picks this face up via TtfChromeBoldGet().
    // Failure is non-fatal — the dispatcher degrades to the Regular face
    // (or to double-paint bitmap if even Regular failed).
    duetos::core::InitcallRegisterOrPanic(
        duetos::core::Phase::Drivers, "chrome-font-bold-load",
        []()
        {
            const auto* bytes = duetos::drivers::video::generated::kBinChromeFontBoldBytes;
            const auto size =
                static_cast<duetos::u32>(sizeof(duetos::drivers::video::generated::kBinChromeFontBoldBytes));
            auto r = duetos::drivers::video::TtfLoad(bytes, size);
            if (r.has_value())
            {
                g_chrome_bold_font_storage = r.value();
                duetos::drivers::video::TtfChromeBoldSet(&g_chrome_bold_font_storage);
                duetos::arch::SerialWrite("[boot] chrome font bold (Liberation Sans Bold) loaded + registered\n");
            }
            else
            {
                duetos::arch::SerialWrite(
                    "[boot] chrome font bold load FAILED — Bold weight will degrade to Regular\n");
            }
            return duetos::core::Result<void>{};
        });
    // Fallback fonts for what the chrome font cannot draw: Noto Sans
    // (accented Latin, Greek, Cyrillic) and Noto Sans JP (kana, a small
    // kanji set). Registered after the chrome fonts, in this order. A
    // failure is not fatal: those code points keep drawing as before.
    duetos::core::InitcallRegisterOrPanic(
        duetos::core::Phase::Drivers, "chrome-font-fallback-load",
        []()
        {
            namespace v = duetos::drivers::video;
            const char* failed = nullptr;
            auto latin = v::TtfLoad(v::generated::kBinFallbackFontLatinBytes,
                                    static_cast<duetos::u32>(sizeof(v::generated::kBinFallbackFontLatinBytes)));
            auto cjk = v::TtfLoad(v::generated::kBinFallbackFontCjkBytes,
                                  static_cast<duetos::u32>(sizeof(v::generated::kBinFallbackFontCjkBytes)));
            if (!latin.has_value())
            {
                failed = "latin-load";
            }
            else if (!cjk.has_value())
            {
                failed = "cjk-load";
            }
            else
            {
                g_fallback_latin_font_storage = latin.value();
                g_fallback_cjk_font_storage = cjk.value();
                if (!v::TtfChromeFallbackAdd(&g_fallback_latin_font_storage) ||
                    !v::TtfChromeFallbackAdd(&g_fallback_cjk_font_storage))
                {
                    failed = "register";
                }
                // o-acute (composite in the chrome font), Greek alpha,
                // hiragana A and the first kanji of the ja-JP "Settings".
                else if (!v::TtfFontCanDraw(g_fallback_latin_font_storage, 0x00F3u) ||
                         !v::TtfFontCanDraw(g_fallback_latin_font_storage, 0x03B1u) ||
                         !v::TtfFontCanDraw(g_fallback_cjk_font_storage, 0x3042u) ||
                         !v::TtfFontCanDraw(g_fallback_cjk_font_storage, 0x8A2Du))
                {
                    failed = "coverage";
                }
                else if (!v::TtfAnyFontCanDraw(0x00F3u) || !v::TtfAnyFontCanDraw(0x30ABu) ||
                         v::TtfAnyFontCanDraw(0xE000u))
                {
                    failed = "chain";
                }
            }
            if (failed == nullptr)
            {
                duetos::arch::SerialWrite("[chrome-fallback-selftest] PASS (latin+cjk fallback fonts registered)\n");
            }
            else
            {
                duetos::arch::SerialWrite("[chrome-fallback-selftest] FAIL (");
                duetos::arch::SerialWrite(failed);
                duetos::arch::SerialWrite(")\n");
            }
            return duetos::core::Result<void>{};
        });
    // Parse the embedded wallpaper SVGs once into static SvgImage
    // instances. WallpaperPaint then layers them on the matching
    // theme paints (DuetMark + topo for Duet family; syscalls grid
    // for Slate10).
    duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Drivers, "wallpaper-svg-init",
                                          []()
                                          {
                                              duetos::drivers::video::WallpaperSvgInit();
                                              return duetos::core::Result<void>{};
                                          });
    RESULT_LOG_AND_DROP(duetos::core::RunPhase(duetos::core::Phase::Drivers), "boot", "RunPhase Drivers");
    duetos::diag::BootStepMark("chrome-fonts-theme");
    duetos::drivers::video::SplashAdvancePhase("chrome fonts");

    // Phase::Drivers ran the DPMS-hook initcall — by this point the
    // canonical backend dispatcher is wired into the bookkeeper, so
    // the self-test that exercises the full hook path is finally
    // legal to run. (The bare `DpmsSelfTest()` earlier installed +
    // tore down its own test hooks; it deliberately runs before
    // any real hook is registered.)
    DUETOS_BOOT_SELFTEST(duetos::drivers::gpu::DisplayPowerSelfTest());

    // GUI composition. Order for every paint pass:
    //   1. Desktop fill
    //   2. Desktop banner text
    //   3. Windows in z-order (back-to-front)
    //   4. Widgets (buttons on top of windows for v0)
    //   5. Cursor on top (CursorShow re-samples backing)
    //
    // Wrapped in a file-scope helper so both the initial boot
    // paint AND the window-drag path (mouse reader thread) can
    // repaint the whole surface with one call.
    //
    // Initial theme selection honours the kernel cmdline
    // (theme=classic / theme=slate10 / theme=amber / theme=duet);
    // default is the classic teal palette the first GUI slice
    // shipped. Ctrl+Alt+Y cycles at runtime.
    {
        const char* early_cmdline = FindBootCmdline(multiboot_info);
        for (int i = 0; i < static_cast<int>(duetos::drivers::video::ThemeId::kCount); ++i)
        {
            const auto id = static_cast<duetos::drivers::video::ThemeId>(i);
            if (CmdlineMatches(early_cmdline, "theme", duetos::drivers::video::ThemeIdName(id)))
            {
                duetos::drivers::video::ThemeSet(id);
                break;
            }
        }
        // tactility=on / tactility=off / tactility=default — runtime
        // override for the per-theme tactility_enabled flag. The
        // "default" / unset path leaves the override at -1 (follow
        // active theme).
        if (CmdlineMatches(early_cmdline, "tactility", "off"))
        {
            duetos::drivers::video::ThemeSetTactilityOverride(0);
        }
        else if (CmdlineMatches(early_cmdline, "tactility", "on"))
        {
            duetos::drivers::video::ThemeSetTactilityOverride(1);
        }
        // Pass B: motion=on|off|auto runtime override. kAuto (default)
        // honours the active theme's motion_intensity. tactility_enabled
        // remains the master gate — motion=on under HighContrast still
        // produces zero motion.
        if (CmdlineMatches(early_cmdline, "motion", "off"))
        {
            duetos::drivers::video::ThemeSetMotionOverride(duetos::drivers::video::MotionOverride::kOff);
        }
        else if (CmdlineMatches(early_cmdline, "motion", "on"))
        {
            duetos::drivers::video::ThemeSetMotionOverride(duetos::drivers::video::MotionOverride::kOn);
        }
        // "auto" (or absent) leaves the default kAuto — no call needed.
    }
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::ThemeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::BlendSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::ShadowSelfTest());
    // Tactility umbrella aggregator (spec §8.2). Emits a single
    // [tactility-selftest] PASS line iff every sub-test passed;
    // any FAIL already fired its own probe + sentinel, no need
    // for a fourth FAIL line. The umbrella stays silent until
    // Task 10's tactility-matrix invariants land — at which point
    // ThemeSelfTest's PASS flag implies the per-theme intensity
    // matrix is populated, completing the umbrella's contract.
    if constexpr (::duetos::core::kBootSelfTests)
    {
        if (duetos::drivers::video::BlendSelfTestPassed() && duetos::drivers::video::ShadowSelfTestPassed() &&
            duetos::drivers::video::ThemeSelfTestPassed())
        {
            duetos::arch::SerialWrite(
                "[tactility-selftest] PASS (per-effect: shadow=ok, hover=ok, press=ok, glow=ok)\n");
        }
    }
    // Pass B self-tests — first-impression moments. SplashSelfTest walks
    // the full state-machine without touching the real framebuffer.
    // WallpaperMotionSelfTest validates the three motion paths + phase
    // math. LoginGuiSelfTest asserts corner-card coords + format helpers.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::SplashSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::WallpaperMotionSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::LoginGuiSelfTest());
    // Pass B umbrella — emits a single sentinel iff all three sub-tests
    // passed. Any FAIL already fired its own probe + serial line; the
    // umbrella does not emit a fake PASS that masks a FAIL.
    if constexpr (::duetos::core::kBootSelfTests)
    {
        if (duetos::drivers::video::SplashSelfTestPassed() && duetos::drivers::video::WallpaperMotionSelfTestPassed() &&
            duetos::core::LoginGuiSelfTestPassed())
        {
            duetos::arch::SerialWrite("[pass-b-selftest] PASS (splash=ok, wallpaper-motion=ok, login-gui=ok)\n");
        }
    }
    // Pass C — typography hierarchy. ChromeTextSelfTest validates the
    // role->pixel-size table, dispatch path per font_kind, and that
    // Measure is deterministic. The umbrella fires iff the self-test
    // passed; the boot-log analyzer keys its Pass C section off the
    // `[pass-c-selftest] PASS` sentinel.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::ChromeTextSelfTest());
    if constexpr (::duetos::core::kBootSelfTests)
    {
        if (duetos::drivers::video::ChromeTextSelfTestPassed())
        {
            duetos::arch::SerialWrite("[pass-c-selftest] PASS (chrome-text=ok)\n");
        }
    }
    // GDI client-area display list. Guards the per-window primitive
    // ring invariants the Win32 BeginPaint paint cycle depends on
    // (fresh-empty, cap + evict-oldest, clear-resets) — a regression
    // here is what makes a PE's client area ghost or lose its
    // earliest primitives. Emits `[displaylist-selftest] PASS`.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::WindowDisplayListSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::WindowMessageIdentitySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::WindowForegroundLockSelfTest());
    // Windows stay reachable when the resolution changes: the relayout
    // every mode change runs (DesktopSetResolution), on scratch windows.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::DesktopRelayoutSelfTest());
    // Pass D — app-widget framework. AppWidgetsSelfTest constructs
    // each concrete widget (button/listrow/label/panel), drives
    // synthetic mouse events, and verifies state-flag transitions
    // + on_click dispatch. The `[pass-d-selftest] PASS (widgets=ok, apps=28/28)`
    // umbrella is evaluated by `BootEmitPassDSelftestSummary()` after BOTH
    // `BootBringupDesktop()` (widgets + 27 apps) and `BootBringupDevices()`
    // (`ScreenshotSelfTest`) complete.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::app_widgets::AppWidgetsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::settings::SettingsDateTimeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::settings::SettingsDisplaySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::settings::SettingsKeyboardSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::settings::SettingsMouseSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::settings::SettingsSoundSelfTest());
    duetos::drivers::video::SplashAdvancePhase("theme online");
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::NotifySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::MagnifierSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::time::TimezoneSelfTest());
    // The i18n / IME / a11y self-tests reset the GLOBAL accessibility tree,
    // compositor bindings, IME bridge and locale state, so they must run
    // BEFORE the first WindowRegister below: run after it, they unbound
    // every desktop window from the screen reader and left it disabled.
    // ImeA11yLiveHooksSelfTest runs last of the three: it refuses to run
    // over live bindings and restores the boot defaults (screen reader on,
    // en-US) that the first two leave cleared.
    DUETOS_BOOT_SELFTEST(duetos::accessibility::I18nImeA11ySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::i18n::I18nA11yBridgeSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::i18n::ImeA11yLiveHooksSelfTest());
    const auto& theme0 = duetos::drivers::video::ThemeCurrent();

    // CALCULATOR — native DuetOS app. Window chrome first,
    // then CalculatorInit registers its 16 buttons + content
    // drawer against the returned handle. Width / height are
    // sized to fit the 4x4 keypad (4 * 68 + 3 * 4 = 284 px
    // wide + 2 * 8 inset = 300; 4 * 36 + 3 * 4 + 60 top
    // inset + 4 bottom = 220). Colours come from the active
    // theme so Ctrl+Alt+Y re-hues without touching layout.
    using Role = duetos::drivers::video::ThemeRole;
    auto theme_chrome = [&](Role role)
    {
        duetos::drivers::video::WindowChrome c{};
        c.colour_border = theme0.window_border;
        c.colour_title = theme0.role_title[static_cast<duetos::u32>(role)];
        c.colour_client = theme0.role_client[static_cast<duetos::u32>(role)];
        c.colour_close_btn = theme0.window_close;
        c.title_height = 22;
        return c;
    };

    duetos::diag::BootStepMark("app-windows");
    duetos::drivers::video::WindowChrome win_a_chrome = theme_chrome(Role::Calculator);
    win_a_chrome.x = 60;
    win_a_chrome.y = 60;
    win_a_chrome.w = 300;
    // Sized for the 4x5 keypad (grid top offset 100 + 5*36 buttons +
    // 4*4 gaps = 296) plus the tallest title bar in the palette table
    // (30 across the Duet family) and the 4-px client inset. Was 322,
    // which assumed a 22-px title bar and let the bottom key row paint
    // 8 px past the client rect on every Duet boot.
    win_a_chrome.h = 330;
    const duetos::drivers::video::WindowHandle calc_handle =
        duetos::drivers::video::WindowRegister(win_a_chrome, "Calculator");
    duetos::drivers::video::ThemeRegisterWindow(Role::Calculator, calc_handle);
    duetos::apps::calculator::CalculatorInit(calc_handle);
    duetos::drivers::video::WindowSetVisible(calc_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::calculator::CalculatorSelfTest());

    duetos::drivers::video::WindowChrome win_b_chrome = theme_chrome(Role::Notes);
    win_b_chrome.x = 500;
    win_b_chrome.y = 100;
    win_b_chrome.w = 380;
    win_b_chrome.h = 200;
    // NOTES — native DuetOS notes app, titled as the launcher and the Duet
    // start menu's app list name it (test-app-window-title-contract.py). The content-draw
    // callback is installed inside NotesInit; the kbd-reader
    // thread below routes keystrokes here when this window
    // is active (focus == keyboard owner).
    const duetos::drivers::video::WindowHandle notes_handle =
        duetos::drivers::video::WindowRegister(win_b_chrome, "Notes");
    duetos::drivers::video::ThemeRegisterWindow(Role::Notes, notes_handle);
    duetos::apps::notes::NotesInit(notes_handle);
    duetos::drivers::video::WindowSetVisible(notes_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::notes::NotesSelfTest());

    // Task Manager window — a window whose content drawer
    // prints live scheduler + memory stats. The ui-ticker's
    // 1 Hz recompose refreshes it for free.
    duetos::drivers::video::WindowChrome taskman_chrome = theme_chrome(Role::TaskManager);
    taskman_chrome.x = 180;
    taskman_chrome.y = 310;
    // Bigger default size for the 5-column per-task list — the
    // original 340x170 aggregate-stats panel is too narrow to
    // host PID + NAME + STATE + CPU% + TICKS without truncation.
    taskman_chrome.w = 520;
    taskman_chrome.h = 260;
    const duetos::drivers::video::WindowHandle taskman_handle =
        duetos::drivers::video::WindowRegister(taskman_chrome, "Task Manager");
    duetos::drivers::video::ThemeRegisterWindow(Role::TaskManager, taskman_handle);
    duetos::drivers::video::WindowSetVisible(taskman_handle, false);

    // Live log viewer window — renders a compact view of the
    // klog ring (the same ring `dmesg` prints). Refreshes every
    // ui-ticker beat, so kernel activity appears without the
    // user having to flip consoles.
    duetos::drivers::video::WindowChrome logview_chrome = theme_chrome(Role::LogView);
    logview_chrome.x = 160;
    logview_chrome.y = 260;
    logview_chrome.w = 540;
    logview_chrome.h = 260;
    const duetos::drivers::video::WindowHandle logview_handle =
        duetos::drivers::video::WindowRegister(logview_chrome, "Kernel Log");
    duetos::drivers::video::ThemeRegisterWindow(Role::LogView, logview_handle);
    duetos::drivers::video::WindowSetVisible(logview_handle, false);
    // Subtitle for Duet-era chrome to render next to the title.
    // Themes that don't read it (Classic / Slate10 / Amber)
    // ignore the field; the storage is unconditional.
    // "\xB7" is U+00B7 MIDDLE DOT as a single Latin-1 byte, which is what
    // the glyph path wants: Font8x8Lookup indexes raw bytes (0xC2 is A
    // circumflex, not a UTF-8 lead byte) and the TTF path maps the byte
    // straight to a codepoint. Writing the character literally in this
    // UTF-8 source would emit C2 B7 and render as "Â·".
    duetos::drivers::video::WindowSetSubtitle(logview_handle, "/sys/klog | live");
    duetos::drivers::video::WindowSetRepaintPeriod(logview_handle, 1000U);

    duetos::drivers::video::WindowSetContentDraw(
        logview_handle,
        [](duetos::u32 cx, duetos::u32 cy, duetos::u32 cw, duetos::u32 ch, void*)
        {
            // Shared state so the klog chunk callback knows
            // where to render. Compositor mutex is held
            // around the whole compose so these statics are
            // race-free.
            //
            // Severity colouring: the first chunk per log line is
            // always the 4-byte tag ("[I] " / "[W] " / "[E] " / "[D] ")
            // from LevelTag(). The reference (docs/aurora-theme
            // screenshots/17-kernel-log.png) colours the LEVEL TAG only
            // and leaves the body a muted grey, so a healthy boot reads
            // as a calm column with the few warnings standing out —
            // rather than the wall of saturated cyan the old paint
            // produced by tinting whole lines. Warnings and errors are
            // the documented exception: the design does wash the whole
            // message for those two levels.
            //
            // Mono CONTENT stays mono: this is a log, not chrome text.
            constexpr duetos::u32 kFgInfoFlat = 0x00A0C8FF;  // muted blue-white
            constexpr duetos::u32 kFgWarnFlat = 0x00FFD860;  // amber
            constexpr duetos::u32 kFgErrorFlat = 0x00FF6050; // soft red
            constexpr duetos::u32 kFgDebugFlat = 0x00808080; // grey
            const u32 raw_bg = duetos::drivers::video::ThemeCurrent()
                                   .role_client[static_cast<duetos::u32>(duetos::drivers::video::ThemeRole::LogView)];
            const auto pal = duetos::drivers::video::app_widgets::AppPaletteFor(raw_bg);
            const u32 bg_rgb = pal.aurora ? pal.body : raw_bg;
            const bool light_bg = duetos::drivers::video::app_widgets::AppLuma(bg_rgb) > 128u;
            struct Render
            {
                duetos::u32 cx, cy, col, row, max_col, max_row, row_h;
                // Per-level tag colours, resolved once per paint.
                duetos::u32 info, warn, error, debug;
                // Body ink for a non-warning line, and the colour the
                // NEXT character is painted in.
                duetos::u32 body_fg, fg, bg;
                bool done;
            };
            static Render r;
            r.cx = cx;
            r.cy = cy;
            r.col = 0;
            r.row = 0;
            // 12-px rows under Aurora: the design's line-height is
            // 20/11.5 px, i.e. comfortably leaded. 10 px stays on the
            // flat palettes so their row count is unchanged.
            r.row_h = pal.aurora ? 12u : 10u;
            r.max_col = cw / 8;
            r.max_row = ch / r.row_h;
            if (light_bg)
            {
                r.info = 0x000B6B60;
                r.warn = 0x009A5600;
                r.error = 0x00B42318;
                r.debug = 0x00526071;
                r.body_fg = 0x001E293B;
            }
            else
            {
                r.info = pal.aurora ? duetos::drivers::video::ReadableTint(pal.accent, bg_rgb) : kFgInfoFlat;
                r.warn = pal.aurora ? duetos::drivers::video::ReadableTint(pal.accent_peer, bg_rgb) : kFgWarnFlat;
                r.error = pal.aurora ? pal.danger : kFgErrorFlat;
                r.debug = pal.aurora ? pal.ink_3 : kFgDebugFlat;
                r.body_fg = pal.aurora ? pal.ink_2 : kFgInfoFlat;
            }
            r.fg = r.body_fg;
            r.bg = bg_rgb;
            r.done = false;
            duetos::drivers::video::FramebufferFillRect(cx, cy, cw, ch, r.bg);
            duetos::core::DumpLogRingTo(
                [](const char* s)
                {
                    if (r.done || s == nullptr)
                        return;
                    // Severity detection: first char per chunk
                    // is '[' for the tag chunks klog emits.
                    // Other chunks (subsystem, message) don't
                    // start with '[' so won't match.
                    // Ink the REST of this line takes once the tag has
                    // been painted. Info / debug fall back to the muted
                    // body ink; warnings and errors keep their wash for
                    // the whole message, per the design.
                    duetos::u32 rest_fg = r.fg;
                    if (s[0] == '[' && s[2] == ']')
                    {
                        switch (s[1])
                        {
                        case 'I':
                            r.fg = r.info;
                            rest_fg = r.body_fg;
                            break;
                        case 'W':
                            r.fg = r.warn;
                            rest_fg = r.warn;
                            break;
                        case 'E':
                            r.fg = r.error;
                            rest_fg = r.error;
                            break;
                        case 'D':
                            r.fg = r.debug;
                            rest_fg = r.debug;
                            break;
                        default:
                            break;
                        }
                    }
                    while (*s != '\0')
                    {
                        const char c = *s++;
                        if (c == '\n')
                        {
                            ++r.row;
                            r.col = 0;
                            if (r.row >= r.max_row)
                            {
                                r.done = true;
                                return;
                            }
                            continue;
                        }
                        if (r.col >= r.max_col)
                        {
                            ++r.row;
                            r.col = 0;
                            if (r.row >= r.max_row)
                            {
                                r.done = true;
                                return;
                            }
                        }
                        duetos::drivers::video::FramebufferDrawChar(r.cx + r.col * 8, r.cy + r.row * r.row_h, c, r.fg,
                                                                    r.bg);
                        ++r.col;
                    }
                    r.fg = rest_fg;
                });
        },
        nullptr);

    // Per-task list with sort + kill — see kernel/apps/taskman.cpp.
    // Replaces the original 7-row aggregate-stats panel; the
    // header still shows CPU% / IDLE% / MEM totals, then a row
    // per task with PID, name, state, since-boot CPU%, and ticks.
    duetos::apps::taskman::TaskmanInit(taskman_handle);
    DUETOS_BOOT_SELFTEST(duetos::apps::taskman::TaskmanSelfTest());

    // FILES — native DuetOS file browser. Lists the ramfs
    // trusted root; Up/Down to move, Enter to descend, Backspace
    // or 'B' to go back.
    duetos::drivers::video::WindowChrome files_chrome = theme_chrome(Role::Files);
    files_chrome.x = 220;
    files_chrome.y = 160;
    files_chrome.w = 400;
    files_chrome.h = 200;
    const duetos::drivers::video::WindowHandle files_handle =
        duetos::drivers::video::WindowRegister(files_chrome, "Files");
    duetos::drivers::video::ThemeRegisterWindow(Role::Files, files_handle);
    duetos::apps::files::FilesInit(files_handle);
    duetos::drivers::video::WindowSetVisible(files_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::files::FilesSelfTest());

    // CLOCK — 7-segment-style wall clock. No input, refreshes
    // via the 1 Hz ui-ticker. Sized tight around the digit row
    // (6 digits + 2 colons + gaps) with room for a date line.
    duetos::drivers::video::WindowChrome clock_chrome = theme_chrome(Role::Clock);
    clock_chrome.x = 640;
    clock_chrome.y = 520;
    clock_chrome.w = 240;
    clock_chrome.h = 110;
    const duetos::drivers::video::WindowHandle clock_handle =
        duetos::drivers::video::WindowRegister(clock_chrome, "Clock");
    duetos::drivers::video::ThemeRegisterWindow(Role::Clock, clock_handle);
    duetos::apps::clock::ClockInit(clock_handle);
    duetos::drivers::video::WindowSetVisible(clock_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::clock::ClockSelfTest());

    // GFX DEMO — native graphics demonstration. Renders a per-
    // pixel computed image (RGB gradient + sine-wave overlay +
    // concentric rings) into its window's client area, exercising
    // the same FramebufferPutPixel / FramebufferFillRect /
    // FramebufferDrawString primitives that the DirectX v0 path
    // uses internally. Visible proof that the kernel's pixel
    // pipeline produces real graphical output, not just glyphs.
    duetos::drivers::video::WindowChrome gfx_chrome = theme_chrome(Role::GfxDemo);
    // 340-px-wide window anchored so the full chrome (title +
    // subtitle "MODE N/5 …") fits inside a 1024-wide framebuffer.
    // Previous x=900 clipped the right ~216 px off-screen, leaving
    // the title bar reading "GFX DEM" and the subtitle "PLASM".
    gfx_chrome.x = 660;
    gfx_chrome.y = 40;
    gfx_chrome.w = 340;
    gfx_chrome.h = 280;
    const duetos::drivers::video::WindowHandle gfx_handle =
        duetos::drivers::video::WindowRegister(gfx_chrome, "GFX Demo");
    duetos::drivers::video::ThemeRegisterWindow(Role::GfxDemo, gfx_handle);
    duetos::apps::gfxdemo::GfxDemoInit(gfx_handle);
    duetos::drivers::video::WindowSetVisible(gfx_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::gfxdemo::GfxDemoSelfTest());

    // DEBUGGER — native interactive debugger app (memory view +
    // edit, regs, breakpoints, watchlist, byte-pattern scan,
    // disassembly). DbgInit registers its own window via
    // WindowRegister using a Slate-10-friendly chrome, so we
    // don't pre-register one here.
    duetos::apps::dbg::DbgInit();
    duetos::drivers::video::WindowSetRepaintPeriod(duetos::apps::dbg::DbgWindow(), 1000U);
    DUETOS_BOOT_SELFTEST(duetos::apps::dbg::DbgSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::dbg::render::DbgRenderSelfTest());

    // SETTINGS — unified panel that wraps the Ctrl+Alt chord
    // surfaces (theme cycle / direct picker, opacity step, high-
    // contrast preset, default reset) plus a wall-clock and
    // about readout. Hidden by default; raised from the Start
    // menu's SETTINGS entry.
    duetos::drivers::video::WindowChrome settings_chrome = theme_chrome(Role::Settings);
    settings_chrome.x = 290;
    settings_chrome.y = 90;
    settings_chrome.w = 450;
    settings_chrome.h = 360;
    const duetos::drivers::video::WindowHandle settings_handle =
        duetos::drivers::video::WindowRegister(settings_chrome, "Settings");
    duetos::drivers::video::ThemeRegisterWindow(Role::Settings, settings_handle);
    duetos::apps::settings::SettingsInit(settings_handle);
    duetos::drivers::video::WindowSetVisible(settings_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::settings::SettingsSelfTest());

    // IMAGE VIEWER — opens BMP files from the FAT32 root volume.
    // Pairs with the Screenshot app (Ctrl+Alt+P): every capture
    // lands as a 32-bpp top-down BMP this viewer accepts byte-
    // for-byte. Hidden by default; raised from the Start menu's
    // IMAGE VIEWER entry. N/P cycle images, R re-scans the root.
    duetos::drivers::video::WindowChrome image_chrome = theme_chrome(Role::ImageView);
    image_chrome.x = 280;
    image_chrome.y = 90;
    image_chrome.w = 460;
    image_chrome.h = 360;
    const duetos::drivers::video::WindowHandle image_handle =
        duetos::drivers::video::WindowRegister(image_chrome, "Image Viewer");
    duetos::drivers::video::ThemeRegisterWindow(Role::ImageView, image_handle);
    duetos::apps::imageview::ImageViewInit(image_handle);
    duetos::drivers::video::WindowSetVisible(image_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::imageview::ImageViewSelfTest());

    // ABOUT — windowed system-info readout. Replaces the legacy
    // two-line "ABOUT DUETOS" console message; raised from the
    // Start menu's ABOUT entry. Refreshes on every compositor
    // tick so uptime + heap counters update visibly.
    duetos::drivers::video::WindowChrome about_chrome = theme_chrome(Role::About);
    about_chrome.x = 360;
    about_chrome.y = 140;
    about_chrome.w = 360;
    about_chrome.h = 220;
    const duetos::drivers::video::WindowHandle about_handle =
        duetos::drivers::video::WindowRegister(about_chrome, "About DuetOS");
    duetos::drivers::video::ThemeRegisterWindow(Role::About, about_handle);
    duetos::apps::about::AboutInit(about_handle);
    duetos::drivers::video::WindowSetVisible(about_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::about::AboutSelfTest());

    // HELP — windowed shortcut reference. F1 + Start-menu HELP /
    // SHORTCUTS still print to the framebuffer console (so the
    // text survives a console scrollback); this window is the
    // discovery surface for someone seeing DuetOS for the first
    // time. Static content list — see kernel/apps/help.cpp.
    duetos::drivers::video::WindowChrome help_chrome = theme_chrome(Role::Help);
    help_chrome.x = 180;
    help_chrome.y = 50;
    help_chrome.w = 544;
    help_chrome.h = 480;
    const duetos::drivers::video::WindowHandle help_handle =
        duetos::drivers::video::WindowRegister(help_chrome, "Help");
    duetos::drivers::video::ThemeRegisterWindow(Role::Help, help_handle);
    duetos::apps::help::HelpInit(help_handle);
    // Start hidden like every other app window (ABOUT / Terminal / Device
    // Manager all do this) so the boot desktop isn't dominated by a
    // full-screen help panel. Reachable from the desktop "Help" icon, the
    // F1 key, and the Start menu.
    duetos::drivers::video::WindowSetVisible(help_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::help::HelpSelfTest());

    // BROWSER — minimal HTTP-only browser. Hidden by default;
    // raised from the Start menu's BROWSER entry. Each fetch
    // spawns a one-shot kernel task so the input thread stays
    // responsive.
    duetos::drivers::video::WindowChrome browser_chrome = theme_chrome(Role::Browser);
    browser_chrome.x = 100;
    browser_chrome.y = 60;
    browser_chrome.w = 640;
    browser_chrome.h = 460;
    const duetos::drivers::video::WindowHandle browser_handle =
        duetos::drivers::video::WindowRegister(browser_chrome, "Browser");
    duetos::drivers::video::ThemeRegisterWindow(Role::Browser, browser_handle);
    duetos::apps::browser::BrowserInit(browser_handle);
    duetos::drivers::video::WindowSetVisible(browser_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::BrowserSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::BrowserLogoutSelfTest());
    // DockSurface (browser shell redesign, Phase 1) — snap-dock state
    // machine + geometry for the Assistant/Library surfaces. Pure logic.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::DockSurfaceSelfTest());
    // TabStrip (browser shell redesign, Phase 1) — tab model + shrink-fit
    // layout + hit-testing. One live page at a time (multi-tab = Phase 3).
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::TabStripSelfTest());
    // Omnibox (unified URL/search + toolbar control geometry) and the
    // new-tab StartPage model — browser shell redesign, Phase 1.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::OmniboxSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::StartPageSelfTest());
    // Privileged-Origin Mode: parse the REAL kernel cmdline into the single
    // boot config the Privilege Engine reads (PrivConfigCurrent()). Without the
    // --allow-claude-system-access flag this stays available=false, so the
    // browser never shows the arm affordance and no binding is ever installed
    // (the feature ships dark unless the operator opts in at boot).
    {
        duetos::security::privilege::PrivConfig priv_cfg;
        duetos::security::privilege::PrivConfigParse(FindBootCmdline(multiboot_info), priv_cfg);
        duetos::security::privilege::PrivConfigSetCurrent(priv_cfg);
        arch::SerialWrite(priv_cfg.available ? "[priv] config: enabled (--allow-claude-system-access)\n"
                                             : "[priv] config: disabled\n");
    }
    // Privileged-Origin Mode (spec §13) security core — the exact-origin +
    // SPKI-pin + no-redirect predicate that gates arming claude.ai/code.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::priv::OriginPredicateSelfTest());
    // Path canonicalisation + scoped-root containment — the broker's security
    // keystone (full adversarial battery: escapes, sibling-prefix, audit.log
    // fold/dot/ADS, dev/proc/sys/boot, separators, control/non-ASCII bytes).
    DUETOS_BOOT_SELFTEST(duetos::security::privilege::ScopeSelfTest());
    // Per-tab arm state machine (arm binds scope; auto-disarm on leaving the
    // privileged origin / per-navigation lifetime).
    DUETOS_BOOT_SELFTEST(duetos::security::privilege::ArmStateSelfTest());
    // Unified client-tagged audit-entry formatter + the broker request
    // validator (the enforcement contract: armed? cap-in-scope? contained?
    // bounds?). Completes the pure Privilege-Engine security core.
    DUETOS_BOOT_SELFTEST(duetos::security::privilege::AuditSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::privilege::BrokerSelfTest());
    // Boot-flag config (--allow-claude-system-access[=roots]) — the master
    // switch + scoped-roots parse; absent => the feature is fully off.
    DUETOS_BOOT_SELFTEST(duetos::security::privilege::PrivConfigSelfTest());
    // window.duetos.* JS host binding (Client A adapter onto the engine) —
    // host-object tree + per-method marshal to the broker validator.
    DUETOS_BOOT_SELFTEST(duetos::web::priv::PrivBindingSelfTest());
    // Privileged-Origin armed-state chrome (crimson omnibox/shield/ribbon/tab/
    // frame) + arm/disarm + Ctrl+Shift+Esc kill switch + per-navigation
    // lifetime — the browser-side Client-A integration. Pixels need VBox; this
    // asserts the arm/disarm/kill/affordance LOGIC headlessly.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::BrowserPrivChromeSelfTest());
    // Local Assistant heuristic backend (Phase 2b) — deterministic intent
    // responder behind the Assistant dock; pure (no fs/net), volume-free.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::AssistantHeuristicSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::web::PngSelfTest());

    // Baseline-JPEG decoder self-test (kernel/web). Sibling of the PNG
    // decoder behind the <img> path: decodes embedded 4:2:0 / 4:2:2 /
    // grayscale baseline fixtures against host-libjpeg references (lossy
    // tolerance) and proves a progressive / truncated / garbage input is
    // rejected without a crash.
    DUETOS_BOOT_SELFTEST(duetos::web::JpegSelfTest());

    // HTML tokenizer + DOM tree builder self-test (kernel/web). Parses
    // representative fragments and asserts the resulting tree; the
    // parse substrate for a future CSS/layout/JS swarm.
    DUETOS_BOOT_SELFTEST(duetos::web::HtmlDomSelfTest());

    // JS "scripts" engine self-test — tree-walking interpreter core.
    // Runs after the browser/net self-tests; proves the step budget
    // kills a runaway script instead of hanging the boot.
    DUETOS_BOOT_SELFTEST(duetos::web::js::JsSelfTest());

    // CSS cascade engine self-test (kernel/web). Parses an author sheet
    // over the UA defaults, computes a style per DOM element, and proves
    // specificity ordering, inline-over-sheet, inheritance, a UA default,
    // and display:none. Produces the styles a future layout swarm reads.
    DUETOS_BOOT_SELFTEST(duetos::web::CssSelfTest());
    // JS ⇄ DOM bindings self-test — proves a script can read and MUTATE
    // the parsed page (getElementById/textContent/setAttribute/
    // createElement+appendChild/getElementsByTagName), asserting effects
    // via the console buffer and an independent DOM re-walk.
    DUETOS_BOOT_SELFTEST(duetos::web::JsDomSelfTest());

    // Block + inline layout-engine self-test (kernel/web). Lays the
    // styled DOM out at a fixed width + deterministic glyph metrics and
    // asserts the flat paint-order DISPLAY LIST: a styled box's FillRect
    // rect/color, a bold heading run's y, paragraph word-wrapping,
    // stacked-block y offsets, display:none emitting nothing, and
    // text-align:center shifting a run. Produces the draw commands a
    // future framebuffer painter executes.
    DUETOS_BOOT_SELFTEST(duetos::web::LayoutSelfTest());

    // Display-list painter self-test (kernel/web/paint). Rasterises a
    // handcrafted display list (FillRect, TextRun, Border, ImageBox over
    // a decoded PNG fixture) into an RGBA8888 canvas and asserts pixels:
    // exact fill colour, glyph pixels from the 8x8 console font, border
    // edges, nearest-neighbour image blit, off-canvas clipping, scroll.
    DUETOS_BOOT_SELFTEST(duetos::web::PaintSelfTest());

    // Browser end-to-end render self-test. Drives RenderPage on a canned
    // page (author CSS + heading + box + a DOM-mutating script) through
    // parse->style->script->layout->paint and asserts the painted
    // pixels + that the script mutation reached the display list.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::BrowserRenderSelfTest());

    // Browser LINK navigation self-test. Renders a canned page with a
    // root-relative + absolute <a href>, asserts the layout-tagged link
    // rects resolve to the right absolute URLs, that a hit-test inside a
    // rect maps to the link, and that the follow/focus paths target the
    // resolved URL — all network-free.
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::BrowserLinksSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::browser::BrowserClickSelfTest());

    // CALENDAR — windowed month-view sibling of the read-only
    // taskbar-clock popup. Lets the user page through past / future
    // months. Hidden by default; raised from the Start menu's
    // CALENDAR entry. T jumps back to today.
    duetos::drivers::video::WindowChrome calendar_chrome = theme_chrome(Role::Calendar);
    calendar_chrome.x = 240;
    calendar_chrome.y = 80;
    calendar_chrome.w = 360;
    calendar_chrome.h = 280;
    const duetos::drivers::video::WindowHandle calendar_handle =
        duetos::drivers::video::WindowRegister(calendar_chrome, "Calendar");
    duetos::drivers::video::ThemeRegisterWindow(Role::Calendar, calendar_handle);
    duetos::apps::calendar::CalendarInit(calendar_handle);
    duetos::drivers::video::WindowSetVisible(calendar_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::calendar::CalendarSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::apps::calendar::CalendarPersistSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::LoginDesktopScrubSelfTest());

    // NOTIFICATION CENTER — windowed reader over the toast
    // history ring kept in drivers/video/notify.cpp. Same
    // info-panel chrome family as Calendar / Browser / About.
    duetos::drivers::video::WindowChrome notify_chrome = theme_chrome(Role::NotifyCenter);
    notify_chrome.x = 280;
    notify_chrome.y = 120;
    notify_chrome.w = 380;
    notify_chrome.h = 240;
    const duetos::drivers::video::WindowHandle notify_handle =
        duetos::drivers::video::WindowRegister(notify_chrome, "Notifications");
    duetos::drivers::video::ThemeRegisterWindow(Role::NotifyCenter, notify_handle);
    duetos::apps::notify_center::NotifyCenterInit(notify_handle);
    duetos::drivers::video::WindowSetVisible(notify_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::notify_center::NotifyCenterSelfTest());

    // SYSMON — rolling system monitor: heap-used % + free-list
    // fragmentation, sampled once per ui-ticker tick. About
    // shows a snapshot; Sysmon shows the trend.
    duetos::drivers::video::WindowChrome sysmon_chrome = theme_chrome(Role::Sysmon);
    sysmon_chrome.x = 285;
    sysmon_chrome.y = 95;
    sysmon_chrome.w = 460;
    sysmon_chrome.h = 310;
    const duetos::drivers::video::WindowHandle sysmon_handle =
        duetos::drivers::video::WindowRegister(sysmon_chrome, "System Monitor");
    duetos::drivers::video::ThemeRegisterWindow(Role::Sysmon, sysmon_handle);
    duetos::apps::sysmon::SysmonInit(sysmon_handle);
    duetos::drivers::video::WindowSetVisible(sysmon_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::sysmon::SysmonSelfTest());

    // HEXVIEW — read-only hex / ASCII inspector for FAT32 root
    // files. Loads up to 1 MiB per file; J/K scrolls one row,
    // PageUp/Down by one screen, N/P cycles files. Wider than
    // most app windows because the canonical hex layout is
    // ~616 px (8 + 16*3 + 16 char cells).
    duetos::drivers::video::WindowChrome hex_chrome = theme_chrome(Role::HexView);
    hex_chrome.x = 80;
    hex_chrome.y = 80;
    hex_chrome.w = 640;
    hex_chrome.h = 360;
    const duetos::drivers::video::WindowHandle hex_handle =
        duetos::drivers::video::WindowRegister(hex_chrome, "Hex Viewer");
    duetos::drivers::video::ThemeRegisterWindow(Role::HexView, hex_handle);
    duetos::apps::hexview::HexViewInit(hex_handle);
    duetos::drivers::video::WindowSetVisible(hex_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::hexview::HexViewSelfTest());

    // CHARMAP — codepoint grid; Enter copies selected glyph as
    // UTF-8 to the clipboard so it pastes into Notes / Calculator
    // / Browser via the standard Ctrl+V path.
    duetos::drivers::video::WindowChrome charmap_chrome = theme_chrome(Role::CharMap);
    charmap_chrome.x = 240;
    charmap_chrome.y = 90;
    charmap_chrome.w = 400;
    charmap_chrome.h = 320;
    const duetos::drivers::video::WindowHandle charmap_handle =
        duetos::drivers::video::WindowRegister(charmap_chrome, "Character Map");
    duetos::drivers::video::ThemeRegisterWindow(Role::CharMap, charmap_handle);
    duetos::apps::charmap::CharMapInit(charmap_handle);
    duetos::drivers::video::WindowSetVisible(charmap_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::charmap::CharMapSelfTest());

    // TERMINAL — windowed VT/ANSI host (slice 1 of the ToaruOS
    // clean-room port). Wide window to fit ~80 cells of an 8 px
    // bitmap glyph plus padding; tall enough for ~24 rows of the
    // 10 px terminal cell. See wiki/advanced/Toaru-Port-Plan.md.
    duetos::drivers::video::WindowChrome term_chrome = theme_chrome(Role::Terminal);
    term_chrome.x = 120;
    term_chrome.y = 70;
    term_chrome.w = 680;
    term_chrome.h = 280;
    const duetos::drivers::video::WindowHandle term_handle =
        duetos::drivers::video::WindowRegister(term_chrome, "Terminal");
    duetos::drivers::video::ThemeRegisterWindow(Role::Terminal, term_handle);
    duetos::apps::terminal::TerminalInit(term_handle);
    duetos::drivers::video::WindowSetVisible(term_handle, false);
    DUETOS_BOOT_SELFTEST(duetos::apps::terminal::TerminalSelfTest());

    // Slice 3a: hide the framebuffer console region now that the
    // windowed Terminal is mirroring the same shell content. The
    // console keeps buffering writes (the Terminal's mirror still
    // fires); only the 80x40 paint region is reclaimed for the
    // desktop. Ctrl+Alt+C toggles it visible again on demand.
    duetos::drivers::video::ConsoleSetPaintEnabled(false);

    // NETWORK STATUS — read-only viewer over net::stack accessors.
    // No ThemeRole today; the chrome is seeded from Settings'
    // palette so it sits in the same slate-grey "tools" family.
    {
        duetos::drivers::video::WindowChrome chrome = theme_chrome(Role::Settings);
        chrome.x = 220;
        chrome.y = 110;
        chrome.w = 760;
        chrome.h = 260;
        const duetos::drivers::video::WindowHandle h = duetos::drivers::video::WindowRegister(chrome, "Network Status");
        duetos::drivers::video::WindowSetVisible(h, false);
        duetos::apps::netstatus::NetStatusInit(h);
        DUETOS_BOOT_SELFTEST(duetos::apps::netstatus::NetStatusSelfTest());
    }

    // DEVICE MANAGER — read-only PCI device list. Reached from the Start
    // menu's system group (menu action 61); it has no ThemeRole and no
    // desktop icon.
    {
        duetos::drivers::video::WindowChrome chrome = theme_chrome(Role::TaskManager);
        chrome.x = 200;
        chrome.y = 120;
        chrome.w = 560;
        chrome.h = 320;
        const duetos::drivers::video::WindowHandle h = duetos::drivers::video::WindowRegister(chrome, "Device Manager");
        duetos::drivers::video::WindowSetVisible(h, false);
        duetos::apps::devicemgr::DeviceMgrInit(h);
        DUETOS_BOOT_SELFTEST(duetos::apps::devicemgr::DeviceMgrSelfTest());
    }

    // FIREWALL — empty-state placeholder; honest about the absent
    // filter subsystem. See apps/firewall.h for the GAP marker.
    {
        duetos::drivers::video::WindowChrome chrome = theme_chrome(Role::Settings);
        chrome.x = 190;
        chrome.y = 140;
        chrome.w = 576;
        chrome.h = 260;
        const duetos::drivers::video::WindowHandle h = duetos::drivers::video::WindowRegister(chrome, "Firewall");
        duetos::drivers::video::WindowSetVisible(h, false);
        duetos::apps::firewall::FirewallInit(h);
        DUETOS_BOOT_SELFTEST(duetos::apps::firewall::FirewallSelfTest());
    }

    // NOTE: `[pass-d-selftest]` is emitted by `BootEmitPassDSelftestSummary()`
    // after `BootBringupDevices()` finishes, because `ScreenshotSelfTest()`
    // runs post-FAT32 inside `BootBringupDevices()`.

    // DESKTOP ICONS — the four launchers docs/aurora-theme/README.md §1
    // puts on the bare desktop, in the reference's reading order (Task
    // Manager / Kernel Log across the top row, Inspect / Files below).
    // Double-click raises the bound window.
    //
    // This set is NOT theme-conditional. See Design-Decisions "Desktop
    // icon set is one list for every theme": the palette decides how the
    // shell looks, never which destinations the OS offers, and the icon
    // array is populated once here while `theme` can be switched at any
    // time from the shell or a restored session.
    //
    // "Inspect" opens the native debugger — its Disasm / Memory / Symbols
    // tabs are DuetOS's binary-inspection surface, which is the job the
    // design's Inspect screen does. There is no separate PE-inspector app.
    {
        using duetos::drivers::video::DesktopIconRegister;
        using duetos::drivers::video::IconGlyph;
        using duetos::drivers::video::ThemeRoleWindow;
        DesktopIconRegister("Task Manager", IconGlyph::TaskManager, ThemeRoleWindow(Role::TaskManager));
        DesktopIconRegister("Kernel Log", IconGlyph::KernelLog, ThemeRoleWindow(Role::LogView));
        DesktopIconRegister("Inspect", IconGlyph::Inspect, duetos::apps::dbg::DbgWindow());
        DesktopIconRegister("Files", IconGlyph::Files, ThemeRoleWindow(Role::Files));
        DUETOS_BOOT_SELFTEST(duetos::drivers::video::DesktopIconsSelfTest());
    }

    duetos::diag::BootStepMark("taskbar-console");
    // DESKTOP GADGETS — the clock/date glass panel down the right edge
    // (README §1's gadget column). Painted from DesktopCompose; nothing
    // to register, so this is just the layout self-test.
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::DesktopGadgetsSelfTest());

    // Framebuffer text console. 80x40 chars of boot log at the
    // bottom of the desktop, under the windows in z-order. Dragging
    // a window over it occludes; moving away restores.
    // Taskbar across the bottom of the framebuffer. Placed at
    // runtime so a different resolution still anchors correctly.
    {
        const auto fb_info = duetos::drivers::video::FramebufferGet();
        // Per-theme taskbar height — Duet family ships 36 px,
        // others ship 28. The fallback (theme.taskbar_height
        // == 0 from a stale palette in a future ABI bump) keeps
        // the historical 28-px strip so the chrome stays
        // recognizable.
        const duetos::u32 tb_h = (theme0.taskbar_height != 0) ? theme0.taskbar_height : 28u;
        const duetos::u32 tb_y = (fb_info.height > tb_h) ? fb_info.height - tb_h : 0;
        duetos::drivers::video::TaskbarInit(tb_y, tb_h, theme0.taskbar_bg, theme0.taskbar_fg, theme0.taskbar_accent,
                                            theme0.taskbar_tab_inactive, theme0.taskbar_border);
    }

    // Menu action ids. Ambient MenuContext() carries a target
    // (window handle) for context-menu items that need one.
    //   1..9   — desktop / global actions (ignore context)
    //   10     — raise window (context = WindowHandle)
    //   11     — close window (context = WindowHandle)
    // Range scheme keeps the dispatcher's switch table readable
    // and leaves room for future desktop / window actions without
    // reshuffling ids.

    duetos::drivers::video::ConsoleInit(16, 400, theme0.console_fg, theme0.console_bg);

    // Publish theme0's palette into every chrome owner that
    // didn't already get its colours via Init (the taskbar +
    // console did, the start menu didn't). After this point any
    // theme-cycle hotkey simply re-runs the same publish path.
    duetos::drivers::video::ThemeApplyToAll();

    // Tee kernel log lines to the on-screen console so the desktop
    // shows subsystem activity live — not just the boot seed block.
    // Forwards chunks through ConsoleWrite; no DesktopCompose is
    // triggered here (ui-ticker recomposes at 1 Hz, and user input
    // forces a recompose on demand). IRQ-time klogs race the kbd
    // reader on the char buffer but the damage is bounded to one
    // garbled line at worst; the authoritative log ring is serial.
    // Klog lines route to the dedicated klog console buffer.
    // Ctrl+Alt+F2 switches the render target to that buffer so
    // the user sees live kernel log output; Ctrl+Alt+F1 goes
    // back to the interactive shell buffer. Both consoles share
    // the same screen origin so the flip is in-place.
    duetos::core::SetLogTee([](const char* s) { duetos::drivers::video::ConsoleWriteKlog(s); });
    duetos::drivers::video::SplashAdvancePhase("compositor up");

    // Early-boot file sink: tee every Info+ log line into
    // /tmp/boot.log on tmpfs. Receives one fully-formed line per
    // call — the per-area FAT32 router will replace this sink later
    // (KlogPersistInstall) once a real FS is mounted; until then,
    // every line lands in the single boot.log so post-boot inspection
    // has the early bring-up record. tmpfs caps files at 512 bytes —
    // once that fills, further appends silently truncate, so the
    // file captures the earliest boot-critical Info+ lines.
    duetos::core::SetLogLineSink([](duetos::core::LogLevel, duetos::core::LogArea, const char* line, duetos::u32 len)
                                 { duetos::fs::TmpFsAppend("boot.log", line, len); });
    duetos::drivers::video::ConsoleWriteln("DUETOS BOOT LOG");
    duetos::drivers::video::ConsoleWriteln("=================");
    duetos::drivers::video::ConsoleWriteln("");
    duetos::drivers::video::ConsoleWriteln("LONG-MODE KERNEL        OK");
    duetos::drivers::video::ConsoleWriteln("GDT IDT TSS IST         OK");
    duetos::drivers::video::ConsoleWriteln("PAGING W^X SMEP SMAP    OK");
    duetos::drivers::video::ConsoleWriteln("FRAME ALLOCATOR / HEAP  OK");
    duetos::drivers::video::ConsoleWriteln("ACPI MADT FADT MCFG     OK");
    duetos::drivers::video::ConsoleWriteln("LAPIC IOAPIC HPET       OK");
    duetos::drivers::video::ConsoleWriteln("SCHEDULER + BLOCKING    OK");
    duetos::drivers::video::ConsoleWriteln("PS/2 KEYBOARD           OK");
    duetos::drivers::video::ConsoleWriteln("PS/2 MOUSE              OK");
    duetos::drivers::video::ConsoleWriteln("PCI ENUMERATION         OK");
    duetos::drivers::video::ConsoleWriteln("FRAMEBUFFER + FONT      OK");
    duetos::drivers::video::ConsoleWriteln("WINDOW MANAGER v0       OK");
    duetos::drivers::video::ConsoleWriteln("");
    duetos::drivers::video::ConsoleWriteln("READY.  TRY DRAGGING A WINDOW BY ITS TITLE BAR.");

    duetos::diag::BootStepMark("auth");
    // Account subsystem — seed the built-in admin/guest
    // accounts, run the verify/reject self-test, then arm the
    // login gate below. Order matters: the gate consults the
    // account table, so AuthInit must precede LoginStart.
    // On a CPU without RDRAND nothing has seeded the pool yet, and AuthInit
    // draws the first-boot password from it: collect the health-tested
    // TSC-jitter entropy first. No-op once seeded; if the health tests
    // refuse it the password is still drawn and flagged weak.
    (void)::duetos::core::RandomCollectJitter();
    duetos::core::AuthInit();
    DUETOS_BOOT_SELFTEST(duetos::core::AuthSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::AuthSnapshotSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::AuthLazyMigrationSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::AuthPersistSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::AuthBruteForceProbe());

    // Role-based access control: seed the built-in role table and
    // bind the default memberships. Must precede the broker self-
    // test below (which uses the seeded role policy to authorise
    // the synthetic FsWrite elevation). The grace cache likewise
    // needs an explicit Init before broker calls. Order:
    //   RbacInit -> GraceCacheInit -> BrokerSelfTest -> RbacSelfTest -> GraceCacheSelfTest
    // (See wiki/security/RBAC-and-Elevation.md for the design.)
    duetos::diag::BootStepMark("rbac-broker");
    DUETOS_BOOT_SELFTEST(duetos::security::Blake2bSelfTest());

    DUETOS_BOOT_SELFTEST(duetos::security::Argon2idSelfTest());

    DUETOS_BOOT_SELFTEST(duetos::security::ChaCha20Poly1305SelfTest());

    DUETOS_BOOT_SELFTEST(duetos::security::PersistenceSelfTest());

    DUETOS_BOOT_SELFTEST(duetos::security::PasswordHashV2SelfTest());

    duetos::security::RbacInit();
    duetos::security::GraceCacheInit();
    DUETOS_BOOT_SELFTEST(duetos::security::RbacSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::RbacSnapshotSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::GraceCacheSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::security::BrokerSelfTest());
    // Per-pid prompt cooldown (Win32 token path). Needs the self-test
    // credential window, so it must stay above AuthEndBootSelfTestWindow.
    DUETOS_BOOT_SELFTEST(duetos::security::BrokerRateLimitSelfTest());
    // Secure Attention Key: key filter + secure-screen key policy (pure; no credential).
    DUETOS_BOOT_SELFTEST(duetos::security::SecureAttentionSelfTest());
    // BrokerSelfTest is the last user of the boot self-test credential.
    // Close the window here (debug builds rotate admin to a fresh one-time
    // password; release builds just latch it closed), before the autologin
    // branch and any login surface can reach AuthLogin. "Before the
    // kbd-reader, network and pentest/fuzz harnesses" holds only because of
    // call order: kernel_main runs BootBringupDesktop (this function) before
    // the phases that start those, so keep this call ahead of them if that
    // order ever changes. LoginStart / IdleLockTaskStart repeat the call as
    // no-op backstops.
    duetos::core::AuthEndBootSelfTestWindow();
    DUETOS_BOOT_SELFTEST(duetos::subsystems::win32::TokenAdjustSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::ProcessMayDebugSelfTest());
    // The use-time lease leg needs a live clock (MonotonicNs() is 0 here), so it
    // runs from a Userland-phase initcall, after the scheduler and timers are up.
    if constexpr (duetos::core::kBootSelfTests)
    {
        duetos::core::InitcallRegisterOrPanic(duetos::core::Phase::Userland, "maydebug-lease-selftest",
                                              []()
                                              {
                                                  duetos::core::ProcessMayDebugLeaseSelfTest();
                                                  return duetos::core::Result<void>{};
                                              });
    }
    DUETOS_BOOT_SELFTEST(duetos::subsystems::linux::internal::LinuxIpcScopeSelfTestSysv());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::linux::internal::LinuxIpcScopeSelfTestMq());
    DUETOS_BOOT_SELFTEST(duetos::security::session::MultiuserPkgRdpSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::fs::pkg::MultiuserPkgRdpSrvSelfTest());
    duetos::drivers::video::SplashAdvancePhase("auth ready");

    // Shell welcome + initial prompt. Landing here after every
    // subsystem init line keeps the boot log visible above the
    // prompt — the user sees the tail end of the kernel's own
    // output, then their own typing cursor.
    duetos::diag::BootStepMark("shell-setup");
    duetos::core::ShellInit();
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::ConsoleSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::tty::PtySelfTest());
    DUETOS_BOOT_SELFTEST(duetos::drivers::tty::DevPtsSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::subsystems::linux::DevPtsLinuxSelfTest());
    DUETOS_BOOT_SELFTEST(duetos::core::ShellSelfTest());
    // After /etc/profile and the shell self-test: from here on only a line
    // that owns the session may change shell env / aliases (opus-sec-authz:1).
    duetos::core::ShellConfigSealBootSeeds();
    DUETOS_BOOT_SELFTEST(duetos::drivers::video::OskSelfTest());
    // Every boot desktop window must be visible to the screen reader: a
    // live window without an a11y root (or with a stale name) fails here.
    DUETOS_BOOT_SELFTEST(duetos::i18n::UiA11yWindowCoverageSelfTest());

    // Demo clickable button, owned by window A. x/y are offsets
    // (The CLICK ME demo button previously registered here has
    // been removed — the window it lived in is now the Calculator,
    // which registers its own 4x4 keypad via CalculatorInit above.)

    // Initial display mode. Priority:
    //   1. Runtime kernel cmdline "boot=tty" / "boot=desktop"
    //      (Multiboot2 tag 1 — set via GRUB menu entry).
    //   2. Compile-time DUETOS_BOOT_TTY fallback.
    //   3. Desktop (default).
    // Runtime Ctrl+Alt+T still flips regardless after boot.
    const char* cmdline = FindBootCmdline(multiboot_info);
    if (cmdline != nullptr)
    {
        duetos::arch::SerialLineGuard line;
        SerialWrite("[boot] cmdline: \"");
        SerialWrite(cmdline);
        SerialWrite("\"\n");
    }
    // panic_wait=gdb cmdline arms the panic-wait gate so a
    // panic later in boot stops for GDB attach instead of
    // halting. Cheap latch — bool write. Done here (right
    // after the cmdline is logged) so anything in BootBringup*
    // that can panic benefits from it.
    duetos::diag::PanicWaitInitFromCmdline(cmdline);
    // Pick up the A/B boot-slot hand-off from the bootloader. `slot=a`
    // or `slot=b` is latched as the running slot (boot_slot::
    // BootRunningSlot) -- the one identity the heartbeat's boot-attempt
    // accounting and `update commit` check against the persisted record
    // -- and seeds the in-RAM state's `active` for a boot whose ESP has
    // no slot record (dev / ISO). Absence leaves the running slot
    // unknown, which never charges, confirms or promotes anything.
    if (CmdlineMatches(cmdline, "slot", "b"))
    {
        auto st = duetos::fs::boot_slot::CurrentState();
        st.active = duetos::fs::boot_slot::Slot::kB;
        duetos::fs::boot_slot::SetCurrentState(st);
        duetos::fs::boot_slot::SetBootRunningSlot(duetos::fs::boot_slot::Slot::kB);
        SerialWrite("[boot] boot-slot active=b (from cmdline)\n");
    }
    else if (CmdlineMatches(cmdline, "slot", "a"))
    {
        auto st = duetos::fs::boot_slot::CurrentState();
        st.active = duetos::fs::boot_slot::Slot::kA;
        duetos::fs::boot_slot::SetCurrentState(st);
        duetos::fs::boot_slot::SetBootRunningSlot(duetos::fs::boot_slot::Slot::kA);
        SerialWrite("[boot] boot-slot active=a (from cmdline)\n");
    }
    // Pin the qemu-smoke profile early. Read once, cached. If the
    // cmdline carries `smoke=<profile>`, every subsequent SmokeProfile*
    // query in the boot tail (ring3 spawn gate, Linux ABI gate, sleep-
    // and-exit sentinel) sees a stable answer.
    duetos::test::SmokeProfileInit(cmdline);
    // Opt-in temporal-W^X JIT (`jit=1`, default off) scoped exclusively to the
    // `peexec=` / `elfexec=` target process — never granted to kernel services,
    // default desktop apps, or fork() children.
    g_jit_enabled = CmdlineMatches(cmdline, "jit", "1");
    if (g_jit_enabled)
    {
        SerialWrite("[boot] jit=1 enabled (temporal-W^X scoped to peexec=/elfexec= target)\n");
    }
    // Opt-in Steamworks clean-room offline shim override (`steam_shim=1`,
    // default off). When off, side-by-side DLL search order is unchanged and
    // DuetOS's built-in steam_api64/steam_api acts only as a fallback. When on,
    // SpawnPeFile preloads the built-in shim ahead of SxS.
    g_steam_shim_enabled = CmdlineMatches(cmdline, "steam_shim", "1");
    duetos::core::SetSteamShimPreferred(g_steam_shim_enabled);
    duetos::core::ConfigureLaunchFromCmdline(cmdline);
    if (g_steam_shim_enabled)
    {
        SerialWrite("[boot] steam_shim=1 enabled (built-in steam_api64/steam_api preferred over SxS)\n");
    }
    bool want_tty = false;
    if (CmdlineMatches(cmdline, "boot", "tty"))
    {
        want_tty = true;
    }
    else if (CmdlineMatches(cmdline, "boot", "desktop"))
    {
        want_tty = false;
    }
    else
    {
#ifdef DUETOS_BOOT_TTY
        want_tty = true;
#endif
    }

    // demo-calendar=1 opens the calendar popup at boot so a headless
    // screenshot can capture the widget without needing to inject a
    // mouse click. No effect on normal boots.
    const bool demo_calendar = CmdlineMatches(cmdline, "demo-calendar", "1");

    // demo-browser=1 renders the built-in welcome page and shows the
    // Browser window at boot so a headless screenshot can capture the
    // rendered web engine without injecting a Start-menu click. No
    // effect on normal boots.
    const bool demo_browser = CmdlineMatches(cmdline, "demo-browser", "1");

    // demo-windows=1 unhides a representative set of app windows at
    // boot so a headless screenshot can capture live window chrome.
    // Every app window otherwise registers hidden — it is a launcher,
    // not a running task — which leaves the screenshot harness unable
    // to photograph chrome at all without injecting Start-menu clicks.
    // Windows are looked up by ThemeRole rather than by captured
    // handle so this stays a single block that cannot drift out of
    // sync with the registration order above. No effect on normal
    // boots.
    duetos::diag::BootStepMark("first-compose");
    const bool demo_windows = CmdlineMatches(cmdline, "demo-windows", "1");

    if (want_tty)
    {
        duetos::drivers::video::SetDisplayMode(duetos::drivers::video::DisplayMode::Tty);
        duetos::drivers::video::ConsoleSetOrigin(16, 16);
        duetos::drivers::video::ConsoleSetColours(duetos::drivers::video::TextModeInk(theme0.console_fg), 0x00000000);
        duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
        duetos::diag::BootMarkFirstCompose();
    }
    else
    {
        duetos::drivers::video::DesktopCompose(theme0.desktop_bg, nullptr);
        duetos::diag::BootMarkFirstCompose();
        duetos::drivers::video::CursorInit(theme0.desktop_bg);
        if (demo_windows)
        {
            // WindowRaise is the single "make it visible and active"
            // entry point (the Start menu's role-raise handler uses
            // it too), so raising in order leaves the LAST role
            // focused. GfxDemo is last deliberately: it only renders
            // while it is the active window — otherwise it paints a
            // static "idle card" — so this is what makes the pixel
            // render capturable headlessly.
            static constexpr Role kDemoRoles[] = {Role::Calculator, Role::Notes, Role::TaskManager, Role::Files,
                                                  Role::LogView,    Role::Clock, Role::GfxDemo};
            for (const Role role : kDemoRoles)
            {
                const duetos::drivers::video::WindowHandle h = duetos::drivers::video::ThemeRoleWindow(role);
                if (h != duetos::drivers::video::kWindowInvalid)
                {
                    duetos::drivers::video::WindowRaise(h);
                }
            }
            duetos::drivers::video::DesktopCompose(theme0.desktop_bg, nullptr);
        }
        if (demo_calendar)
        {
            duetos::u32 kx = 0, ky = 0, kw = 0, kh = 0;
            duetos::drivers::video::TaskbarClockBounds(&kx, &ky, &kw, &kh);
            const duetos::u32 ph = duetos::drivers::video::CalendarPanelHeight();
            const duetos::u32 pw = duetos::drivers::video::CalendarPanelWidth();
            const duetos::u32 ax = (kx + kw > pw) ? (kx + kw - pw) : 0;
            const duetos::u32 ay = (ky > ph) ? ky - ph : 0;
            duetos::drivers::video::CalendarOpen(ax, ay);
            duetos::drivers::video::DesktopCompose(theme0.desktop_bg, nullptr);
        }
        if (demo_browser)
        {
            duetos::apps::browser::BrowserOpenDemo();
            duetos::drivers::video::DesktopCompose(theme0.desktop_bg, nullptr);
        }
    }

    // procfs / sysfs snapshots: materialize the static-text
    // dumps NOW so they capture state at the "system ready"
    // mark (just before the login gate, before user input).
    // After this, all five files behave like any other
    // static-bytes ramfs entry.
    duetos::fs::RamfsBoottraceSnapshot();
    duetos::fs::RamfsSyscallsSnapshot();
    duetos::fs::RamfsAbiSnapshot();
    duetos::fs::RamfsCpuhistSnapshot();
    duetos::fs::RamfsInspectSnapshot();

    // Managed services are deliberately not started from this pre-scheduler
    // desktop bringup path. main.cpp admits them only after SchedInit and the
    // Userland initcall phase, when address-space transaction mutexes and
    // task publication are available.

    // peexec=<FATPATH> kernel cmdline: load a Windows PE/.exe off
    // FAT32 vol 0 and spawn it as a Win32 process at boot. This is the
    // automated entry point for running EXTERNAL .exe files staged onto
    // the disk image (tools/test/run-exe.sh stages the exe + sets this
    // cmdline) — it avoids having to drive the interactive shell, so a
    // test harness can boot-run an arbitrary exe and grep the serial.
    // Twin of the PEEXEC shell command. SpawnPeFile validates the image
    // and resolves imports against the preloaded Win32 DLL set; failures
    // surface on the [pe-load] / [dll-load] lines.
    if (cmdline != nullptr)
    {
        namespace fat = duetos::fs::fat32;
        auto find_param = [&](const char* key) -> const char*
        {
            for (const char* p = cmdline; *p != '\0'; ++p)
            {
                if (p != cmdline && p[-1] != ' ' && p[-1] != '\t')
                    continue;
                duetos::u32 i = 0;
                while (key[i] != '\0' && p[i] == key[i])
                    ++i;
                if (key[i] == '\0')
                    return p + i;
            }
            return nullptr;
        };
        // Both runners spawn an image read off a volume (possibly removable
        // media) before login: only in a Debug kernel built with the runners
        // (DUETOS_BOOT_RUNNERS; folded out of Release and of published debug
        // images at compile time), under an emulator, on the harnesses'
        // desktop boot (no smoke=), never on bare metal (core/boot_exec_gate.h).
        const duetos::core::BootExecRunContext boot_exec_ctx{
            .debug_build = duetos::core::kIsDebugBuild,
            .runners_built = duetos::core::kBootRunners,
            .emulator = duetos::arch::IsEmulator(),
            .profile_none = duetos::test::SmokeProfileGet() == duetos::test::SmokeProfile::None,
        };
        const bool boot_exec_allowed = duetos::core::BootExecRunnerEnabled(boot_exec_ctx);
        if (boot_exec_allowed)
            duetos::core::LatBenchStartIfRequested(cmdline);
        const char* hit = find_param("peexec=");
        if (hit != nullptr && !boot_exec_allowed)
        {
            SerialWrite("[peexec] refused: boot runners run only in a debug kernel built with them, under an "
                        "emulator with no smoke= profile (the image is unauthenticated volume content)\n");
            hit = nullptr;
        }
        if (hit != nullptr)
        {
            duetos::u32 n = 0;
            while (n < sizeof(g_peexec_path) - 1 && hit[n] != '\0' && hit[n] != ' ' && hit[n] != '\t')
            {
                g_peexec_path[n] = hit[n];
                ++n;
            }
            g_peexec_path[n] = '\0';

            g_peexec_args[0] = '\0';
            g_peexec_cmdline[0] = '\0';
            const char* ahit = find_param("peexec_args=");
            if (ahit != nullptr && *ahit != '\0')
            {
                duetos::u32 an = 0;
                if (*ahit == '"')
                {
                    ++ahit;
                    while (*ahit != '\0' && *ahit != '"' && an < sizeof(g_peexec_args) - 1)
                    {
                        if (*ahit == '\\' && ahit[1] == '"')
                            ++ahit;
                        g_peexec_args[an++] = *ahit++;
                    }
                }
                else
                {
                    auto hex_nibble = [](char c) -> int
                    {
                        if (c >= '0' && c <= '9')
                            return c - '0';
                        if (c >= 'a' && c <= 'f')
                            return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F')
                            return c - 'A' + 10;
                        return -1;
                    };
                    while (*ahit != '\0' && *ahit != ' ' && *ahit != '\t' && an < sizeof(g_peexec_args) - 1)
                    {
                        if (ahit[0] == '%' && ahit[1] != '\0' && ahit[2] != '\0')
                        {
                            const int hi = hex_nibble(ahit[1]);
                            const int lo = hex_nibble(ahit[2]);
                            if (hi >= 0 && lo >= 0 && ((hi << 4) | lo) != 0)
                            {
                                g_peexec_args[an++] = static_cast<char>((hi << 4) | lo);
                                ahit += 3;
                                continue;
                            }
                        }
                        g_peexec_args[an++] = *ahit++;
                    }
                }
                g_peexec_args[an] = '\0';
                if (an > 0)
                {
                    duetos::u32 cn = 0;
                    for (duetos::u32 i = 0; g_peexec_path[i] != '\0' && cn < sizeof(g_peexec_cmdline) - 1; ++i)
                        g_peexec_cmdline[cn++] = g_peexec_path[i];
                    if (cn + 1 < sizeof(g_peexec_cmdline))
                        g_peexec_cmdline[cn++] = ' ';
                    for (duetos::u32 i = 0; g_peexec_args[i] != '\0' && cn < sizeof(g_peexec_cmdline) - 1; ++i)
                        g_peexec_cmdline[cn++] = g_peexec_args[i];
                    g_peexec_cmdline[cn] = '\0';
                }
            }

            SerialWrite("[peexec] boot-run path=");
            SerialWrite(g_peexec_path);
            if (g_peexec_cmdline[0] != '\0')
            {
                SerialWrite(" cmdline=\"");
                SerialWrite(g_peexec_cmdline);
                SerialWrite("\"");
            }
            SerialWrite(" (deferred — waiting for async storage)\n");
            // MUST NOT block here: storage (nvme/ahci) only enumerates
            // AFTER this bringup returns, so polling for FAT on this
            // thread would stall the boot (and never see a disk). Hand
            // off to a dedicated thread that polls + spawns concurrently.
            (void)duetos::sched::SchedCreate(PeexecDeferredTask, nullptr, "peexec-deferred");
        }

        // elfexec=<PATH> (+ optional elfexec_args=<ARGS>): deferred Linux ELF
        // boot runner used by tools/test/run-elf.sh. Mirrors peexec= above.
        const char* ehit = find_param("elfexec=");
        if (ehit != nullptr && !boot_exec_allowed)
        {
            SerialWrite("[elfexec] refused: boot runners run only in a debug kernel built with them, under an "
                        "emulator with no smoke= profile (the image is unauthenticated volume content)\n");
            ehit = nullptr;
        }
        if (ehit != nullptr)
        {
            duetos::u32 n = 0;
            while (n < sizeof(g_elfexec_path) - 1 && ehit[n] != '\0' && ehit[n] != ' ' && ehit[n] != '\t')
            {
                g_elfexec_path[n] = ehit[n];
                ++n;
            }
            g_elfexec_path[n] = '\0';

            g_elfexec_args[0] = '\0';
            const char* eahit = find_param("elfexec_args=");
            if (eahit != nullptr && *eahit != '\0')
            {
                duetos::u32 an = 0;
                if (*eahit == '"')
                {
                    ++eahit;
                    while (*eahit != '\0' && *eahit != '"' && an < sizeof(g_elfexec_args) - 1)
                    {
                        if (*eahit == '\\' && eahit[1] == '"')
                            ++eahit;
                        g_elfexec_args[an++] = *eahit++;
                    }
                }
                else
                {
                    auto hex_nibble = [](char c) -> int
                    {
                        if (c >= '0' && c <= '9')
                            return c - '0';
                        if (c >= 'a' && c <= 'f')
                            return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F')
                            return c - 'A' + 10;
                        return -1;
                    };
                    while (*eahit != '\0' && *eahit != ' ' && *eahit != '\t' && an < sizeof(g_elfexec_args) - 1)
                    {
                        if (eahit[0] == '%' && eahit[1] != '\0' && eahit[2] != '\0')
                        {
                            const int hi = hex_nibble(eahit[1]);
                            const int lo = hex_nibble(eahit[2]);
                            if (hi >= 0 && lo >= 0 && ((hi << 4) | lo) != 0)
                            {
                                g_elfexec_args[an++] = static_cast<char>((hi << 4) | lo);
                                eahit += 3;
                                continue;
                            }
                        }
                        g_elfexec_args[an++] = *eahit++;
                    }
                }
                g_elfexec_args[an] = '\0';
            }

            SerialWrite("[elfexec] boot-run path=");
            SerialWrite(g_elfexec_path);
            if (g_elfexec_args[0] != '\0')
            {
                SerialWrite(" args=\"");
                SerialWrite(g_elfexec_args);
                SerialWrite("\"");
            }
            SerialWrite(" (deferred — waiting for async storage)\n");
            (void)duetos::sched::SchedCreate(ElfexecDeferredTask, nullptr, "elfexec-deferred");
        }
    }

    // (/bin/duet-pkg now boots via the service manifest above — its
    // `[duet-pkg-selftest] PASS` sentinel still fires on every healthy
    // boot, now under the `duet-pkg` service entry.)

    // Login gate — blocks keyboard input from reaching the shell
    // until a valid session is open. TTY mode prints a classic
    // `username:` / `password:` banner; desktop mode paints a
    // winlogon-style welcome panel over the framebuffer. The
    // kbd-reader thread routes keys to LoginFeedKey while the
    // gate is up.
    //
    // `autologin=1` on the kernel cmdline skips the gate entirely
    // — useful for headless screenshot captures + CI boot smoke
    // tests where the runner can't drive a keyboard. The default
    // remains "login required."
    //
    // Honoured ONLY by lab kernels (util/build_config.h kLabBuild: Debug
    // by default, or the x86_64-release-lab preset). A shipped kernel keeps
    // the gate up: picking an "(autologin)" GRUB entry or editing the boot
    // line must never yield an unauthenticated desktop.
    duetos::diag::BootStepMark("login-gate");
    // Programs started before this line are the system's: no user switch ends them.
    duetos::core::DesktopTurnOpen();
    const bool autologin_requested = CmdlineMatches(cmdline, "autologin", "1");
    const bool autologin = autologin_requested && ::duetos::core::kLabBuild;
    if (autologin_requested && !autologin)
    {
        KLOG_WARN("core/boot", "autologin=1 refused: kernel built without DUETOS_LAB_BUILD; login gate stays up");
    }
    if (!autologin)
    {
        // Structural sentinel for tools/test/autologin-release-gate-smoke.sh.
        SerialWrite("[boot] login gate up\n");
        const auto mode = want_tty ? duetos::core::LoginMode::Tty : duetos::core::LoginMode::Gui;
        if (mode == duetos::core::LoginMode::Gui)
        {
            // The splash has done its job; put the bare wallpaper back
            // (mark, bar and caption go) before the login gate paints its
            // own surface. TTY path skips this — splash
            // never started in TTY mode (SplashInit no-ops when FB is
            // unavailable) so Dismiss is a no-op there too, but we
            // avoid the call for clarity.
            duetos::drivers::video::SplashAdvancePhase("login starting");
            duetos::drivers::video::SplashDismiss();
        }
        duetos::core::LoginStart(mode);
    }
    else
    {
        SerialWrite("[boot] autologin=1 — skipping login gate\n");
        // No session opens here, but the person at the desktop may still
        // restart and shut down.
        duetos::core::AuthMarkAutologinDesktop();
    }
}

void BootEmitPassDSelftestSummary()
{
    if constexpr (::duetos::core::kBootSelfTests)
    {
        using AppPassedFn = bool (*)();
        static constexpr AppPassedFn kPassDApps[] = {
            &duetos::apps::calculator::CalculatorSelfTestPassed,
            &duetos::apps::notes::NotesSelfTestPassed,
            &duetos::apps::files::FilesSelfTestPassed,
            &duetos::apps::taskman::TaskmanSelfTestPassed,
            &duetos::apps::settings::SettingsSelfTestPassed,
            &duetos::apps::browser::BrowserSelfTestPassed,
            &duetos::apps::calendar::CalendarSelfTestPassed,
            &duetos::apps::imageview::ImageViewSelfTestPassed,
            &duetos::apps::clock::ClockSelfTestPassed,
            &duetos::apps::hexview::HexViewSelfTestPassed,
            &duetos::apps::charmap::CharMapSelfTestPassed,
            &duetos::apps::devicemgr::DeviceMgrSelfTestPassed,
            &duetos::apps::firewall::FirewallSelfTestPassed,
            &duetos::apps::help::HelpSelfTestPassed,
            &duetos::apps::netstatus::NetStatusSelfTestPassed,
            &duetos::apps::sysmon::SysmonSelfTestPassed,
            &duetos::apps::about::AboutSelfTestPassed,
            &duetos::drivers::video::NotifySelfTestPassed,
            &duetos::apps::notify_center::NotifyCenterSelfTestPassed,
            &duetos::apps::screenshot::ScreenshotSelfTestPassed,
            &duetos::apps::settings::SettingsDateTimeSelfTestPassed,
            &duetos::apps::settings::SettingsDisplaySelfTestPassed,
            &duetos::apps::settings::SettingsKeyboardSelfTestPassed,
            &duetos::apps::settings::SettingsMouseSelfTestPassed,
            &duetos::apps::settings::SettingsSoundSelfTestPassed,
            &duetos::apps::terminal::TerminalSelfTestPassed,
            &duetos::apps::gfxdemo::GfxDemoSelfTestPassed,
            &duetos::apps::dbg::render::DbgRenderSelfTestPassed,
        };
        constexpr duetos::u32 kPassDAppTotal = static_cast<duetos::u32>(sizeof(kPassDApps) / sizeof(kPassDApps[0]));
        static_assert(kPassDAppTotal == 28, "Pass D migration target count must stay 28");

        const bool widgets_ok = duetos::drivers::video::app_widgets::AppWidgetsSelfTestPassed();
        duetos::u32 apps_ok = 0;
        for (duetos::u32 i = 0; i < kPassDAppTotal; ++i)
        {
            if (kPassDApps[i]())
            {
                ++apps_ok;
            }
        }
        if (widgets_ok && apps_ok == kPassDAppTotal)
        {
            duetos::arch::SerialWrite("[pass-d-selftest] PASS (widgets=ok, apps=28/28)\n");
        }
        else
        {
            auto write_u32 = [](duetos::u32 v)
            {
                char buf[12];
                duetos::u32 pos = sizeof(buf);
                buf[--pos] = '\0';
                if (v == 0)
                {
                    buf[--pos] = '0';
                }
                while (v != 0 && pos > 0)
                {
                    buf[--pos] = static_cast<char>('0' + (v % 10));
                    v /= 10;
                }
                duetos::arch::SerialWrite(&buf[pos]);
            };
            duetos::arch::SerialWrite("[pass-d-selftest] FAIL (widgets=");
            duetos::arch::SerialWrite(widgets_ok ? "ok" : "fail");
            duetos::arch::SerialWrite(", apps=");
            write_u32(apps_ok);
            duetos::arch::SerialWrite("/");
            write_u32(kPassDAppTotal);
            duetos::arch::SerialWrite(")\n");
            KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail,
                        (widgets_ok ? 0ULL : (1ULL << 32)) | static_cast<duetos::u64>(kPassDAppTotal - apps_ok));
        }
    }
}
} // namespace duetos::core
