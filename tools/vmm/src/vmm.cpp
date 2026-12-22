#include "vmm.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <intrin.h> // __debugbreak (used by --break / cfg.breakAtStart)
#include <stdexcept>

#include "debug/host_stop.h"
#include "debug/vmm_dbg.h"

#include "acpi.h"
#include "elf64.h"
#include "host_clock.h"
#include "input/ps2_encode.h"
#include "mmio_emulator.h"
#include "multiboot2.h"

namespace duetos::vmm
{

namespace
{
uint64_t Align2M(uint64_t x)
{
    return (x + 0x1FFFFF) & ~uint64_t(0x1FFFFF);
}

// BSP APIC id. The synthesised MADT advertises exactly one LAPIC
// with id 0, so every IOAPIC-routed line targets APIC 0.
constexpr uint32_t kBspApicId = 0;

// Singleton pointer — set in Vmm ctor, cleared in dtor.
Vmm* g_activeVmm = nullptr;
} // namespace

// static
Vmm* Vmm::Active()
{
    return g_activeVmm;
}

bool Vmm::DbgResolveGpa(uint64_t gva, uint64_t& gpa) const
{
    return m_code->Translate(gva, gpa);
}

void* Vmm::DbgHostPtr(uint64_t gpa, uint64_t len) const
{
    return m_mem->HostPtr(gpa, len);
}

const ElfSymbols::Sym* Vmm::DbgFindSym(const char* name) const
{
    return m_symbols.Find(name);
}

const ElfSymbols& Vmm::DbgSymbols() const
{
    return m_symbols;
}

Vmm::Vmm(VmConfig cfg) : m_cfg(std::move(cfg)), m_part(/*cpuCount=*/1)
{
    // Route B evidence: report whether this host's WinHvPlatform.dll exports
    // the vPCI (device-assignment) API. Diagnostic only; see the GAP in
    // Vmm::HandleIoPort below.
    const VpciSupport vpci = ProbeVpciSupport();
    std::printf("[vmm] vpci: create=%d delete=%d alloc=%d mmio=%d irq-target=%d "
                "irq-map=%d power=%d -> %s\n",
                static_cast<int>(vpci.createDevice), static_cast<int>(vpci.deleteDevice),
                static_cast<int>(vpci.allocateResource), static_cast<int>(vpci.mapMmioRanges),
                static_cast<int>(vpci.interruptTarget), static_cast<int>(vpci.mapInterrupt),
                static_cast<int>(vpci.setPowerState),
                vpci.Complete() ? "api present; device assignment not implemented (GAP)" : "api absent on this host");

    m_mem = std::make_unique<GuestMemory>(m_part, m_cfg.ramBytes);

    LoadedImage img = LoadElf64(m_cfg.kernelPath, *m_mem);
    m_code = std::make_unique<LiveGuestCode>(m_part, *m_mem, img.segments);
    m_hostBridge = std::make_unique<HostBridge>(*m_code);
    m_step = std::make_unique<debug::SingleStep>(*m_code);
    std::printf("[vmm] kernel: entry=0x%llx load=[0x%llx,0x%llx)\n", (unsigned long long)img.entry,
                (unsigned long long)img.lowPaddr, (unsigned long long)img.highPaddr);

    AcpiImage acpi = BuildAcpi(kAcpiGpa, /*lapicCount=*/1);
    m_mem->Write(acpi.baseGpa, acpi.blob.data(), acpi.blob.size());

    const uint64_t reservedEnd =
        Align2M(std::max<uint64_t>({img.highPaddr, kAcpiGpa + acpi.blob.size(), kMbInfoGpa + 0x10000}));

    Mb2Params mp;
    // When the GDB stub is enabled, or --break is about to give a native
    // debugger the chance to Claim(), tell the guest kernel that a debugger
    // host owns #BP/#DB so it stands down its boot-time int3 / DR
    // self-tests (TrapsSelfTest's int3, BpSelfTest, WatchSelfTest), which
    // would otherwise collide with our exception intercept and wedge or
    // corrupt the boot. The kernel keys off the "debugstub=1" cmdline
    // token (see kernel/core/boot_cmdline.cpp).
    mp.cmdline = m_cfg.cmdline;
    if (m_cfg.gdbPort != 0 || (m_cfg.breakAtStart && IsDebuggerPresent()))
    {
        mp.cmdline += " debugstub=1";
    }
    mp.ramBytes = m_cfg.ramBytes;
    mp.reservedEnd = reservedEnd;
    mp.rsdp = acpi.rsdp;

    // Reserve framebuffer region BEFORE building the MB2 mmap so the
    // reserved split in BuildMultiboot2Info sees the FB span and marks
    // it reserved (not available RAM). Order is critical: this must
    // precede BuildMultiboot2Info.
    if (!m_cfg.noWindow)
    {
        uint64_t fbGpa = m_mem->ReserveFramebuffer(m_cfg.fbW, m_cfg.fbH);
        // The framebuffer is carved from the TOP of guest RAM while
        // reservedEnd grows from the bottom (kernel image + ACPI + MB2
        // info). ReserveFramebuffer only checks the region FITS in RAM,
        // so a small --mem with a large --res lets the two collide: the
        // FB would overlap loaded kernel bytes, and the available-RAM
        // entry BuildMultiboot2Info derives from (fbAddr - reservedEnd)
        // would underflow into a ~16 EiB span handed to the guest frame
        // allocator. Fail loudly with the numbers instead.
        if (fbGpa < reservedEnd)
        {
            char msg[256];
            std::snprintf(msg, sizeof(msg),
                          "framebuffer %ux%u (0x%llx bytes) collides with the "
                          "loaded image: fb base 0x%llx < reserved end 0x%llx. "
                          "Increase --mem or lower --res (or pass --no-window).",
                          m_cfg.fbW, m_cfg.fbH, (unsigned long long)m_mem->FramebufferBytes(),
                          (unsigned long long)fbGpa, (unsigned long long)reservedEnd);
            throw std::runtime_error(msg);
        }
        mp.fbAddr = fbGpa;
        mp.fbWidth = m_cfg.fbW;
        mp.fbHeight = m_cfg.fbH;
        mp.fbPitch = m_cfg.fbW * 4;
        mp.fbBpp = 32;
        std::printf("[vmm] framebuffer: gpa=0x%llx %ux%u 32bpp "
                    "pitch=%u bytes=%llu\n",
                    (unsigned long long)fbGpa, m_cfg.fbW, m_cfg.fbH, m_cfg.fbW * 4,
                    (unsigned long long)m_mem->FramebufferBytes());
    }

    std::vector<uint8_t> mbi = BuildMultiboot2Info(mp);
    m_mem->Write(kMbInfoGpa, mbi.data(), mbi.size());

    // IOAPIC-routed lines inject into the WHP-emulated LAPIC. This
    // is thread-safe (WHvRequestInterrupt may be called off the vCPU
    // thread), so the stdin/timer threads can raise lines directly.
    m_ioapic.SetInjector([this](uint32_t vec, uint32_t dest, bool level)
                         { m_part.RequestInterrupt(vec, dest ? dest : kBspApicId, level); });

    SetupVcpu(img.entry, kMbInfoGpa);

    // Symbols power introspection AND the on-fatal trace dump, so
    // load them whether or not gdb is enabled. Non-fatal if absent.
    if (!m_symbols.Load(m_cfg.kernelPath))
    {
        std::printf("[vmm] no kernel symbols (introspection by "
                    "address only)\n");
    }

    if (m_cfg.gdbPort != 0)
    {
        m_gdb = std::make_unique<GdbServer>(m_part, *m_code, m_cfg.gdbPort);
        m_gdb->SetMonitor([this](const std::string& c) { return Monitor(c); });
        // Wire VS Pause / Break-All to a WHP cancellation. The
        // GdbServer watcher thread (started in WaitForConnection)
        // calls this when it sees `\x03` on the gdb socket while the
        // guest is running. CancelRun makes WHvRunVirtualProcessor
        // return with reason=Canceled; the main loop below routes
        // that to a stop-reply + ServeStopped when IrqPending is set,
        // so VS's UI thread gets its expected stop reply instead of
        // freezing the IDE.
        m_gdb->SetOnInterrupt([this] { m_part.CancelRun(0); });
    }

    if (!m_cfg.recordPath.empty())
    {
        if (!m_log.OpenRecord(m_cfg.recordPath))
        {
            throw std::runtime_error("cannot open record file");
        }
        std::printf("[vmm] recording host inputs -> %s\n", m_cfg.recordPath.c_str());
    }
    else if (!m_cfg.replayPath.empty())
    {
        if (!m_log.OpenReplay(m_cfg.replayPath))
        {
            throw std::runtime_error("cannot open/parse replay file");
        }
        m_pit.SetReplay(true);
        std::printf("[vmm] replaying host inputs <- %s "
                    "(exit-seq deterministic)\n",
                    m_cfg.replayPath.c_str());
    }

    // Publish the singleton AFTER all members are constructed (this is the
    // last statement of the ctor body). vmm_dbg::* is only reachable from
    // the VS Immediate window while the vCPU thread is stopped at a
    // native debugger breakpoint — by which time construction has long
    // completed. If a future helper thread ever calls a vmm_dbg:: function
    // before the ctor returns, move this publication to the very end of
    // the function body AND add an std::atomic_thread_fence(release).
    g_activeVmm = this;
}

void Vmm::RaiseGuestLine(uint32_t irq)
{
    if (m_log.mode() == RecMode::Replay)
    {
        return; // the replay pump owns line raises
    }
    if (m_log.mode() == RecMode::Record)
    {
        m_log.Put(m_trace.total(), EvKind::RaiseLine, irq);
    }
    m_ioapic.RaiseLine(irq);
}

void Vmm::DeliverSerial(uint8_t byte)
{
    m_com1.PushRx(byte);
    if (m_log.mode() == RecMode::Record)
    {
        m_log.Put(m_trace.total(), EvKind::SerialRx, byte);
    }
    if (m_com1.RxIrqPending())
    {
        RaiseGuestLine(4); // COM1 = ISA IRQ4
    }
}

void Vmm::PumpReplay()
{
    if (m_log.mode() != RecMode::Replay)
    {
        return;
    }
    Event ev;
    while (m_log.Peek(ev) && ev.seq <= m_trace.total())
    {
        switch (ev.kind)
        {
        case EvKind::SerialRx:
            m_com1.PushRx(static_cast<uint8_t>(ev.a));
            break;
        case EvKind::RaiseLine:
            m_ioapic.RaiseLine(static_cast<uint32_t>(ev.a));
            break;
        case EvKind::Pit2Expire:
            m_pit.ForceExpire();
            break;
        default:
            // Defence in depth: EventLog::ReadNext already refuses to
            // hand out a kind that isn't one of the three above.
            break;
        }
        m_log.Pop();
    }
}

debug::DebugExit Vmm::DbgExitState(const WHV_RUN_VP_EXIT_CONTEXT& exit) const
{
    constexpr uint64_t kTrapFlag = 1ull << 8;
    const WHV_REGISTER_NAME names[] = {WHvX64RegisterRip, WHvX64RegisterRsp, WHvX64RegisterRflags, WHvX64RegisterDr6,
                                       WHvX64RegisterDr7};
    WHV_REGISTER_VALUE v[5] = {};
    m_part.GetRegisters(0, names, 5, v);
    debug::DebugExit at;
    if (exit.ExitReason == WHvRunVpExitReasonException)
    {
        // Measured on AMD: ExceptionParameter is 0 for a #DB, and DR6 already
        // names the cause.
        at.vector = exit.VpException.ExceptionType;
        at.dr6 = v[3].Reg64 | exit.VpException.ExceptionParameter;
        at.dr7 = v[4].Reg64;
    }
    at.rip = v[0].Reg64;
    at.rsp = v[1].Reg64;
    at.trapFlag = (v[2].Reg64 & kTrapFlag) != 0;
    return at;
}

void Vmm::BeginStep()
{
    const debug::DebugExit at = DbgExitState({});
    m_step->Begin(at.rip, at.rsp);
    m_part.SetTrapFlag(0, true);
}

void Vmm::EndStep(const debug::DebugExit& at)
{
    if (!m_step->End(at))
    {
        return;
    }
    m_part.SetTrapFlag(0, false);
    if (at.vector == 1)
    {
        // DR6.BS stays set until software clears it. The guest would take its
        // next own #DB for a single step.
        constexpr uint64_t kStep = 1ull << 14;
        const WHV_REGISTER_NAME n = WHvX64RegisterDr6;
        WHV_REGISTER_VALUE v = {};
        v.Reg64 = at.dr6 & ~kStep;
        m_part.SetRegisters(0, &n, 1, &v);
    }
}

bool Vmm::PassTrapOn(const WHV_RUN_VP_EXIT_CONTEXT& exit)
{
    const uint8_t et = exit.VpException.ExceptionType;
    if (et != 1 && et != 3)
    {
        return false;
    }
    const debug::DebugExit at = DbgExitState(exit);
    const debug::DebugTrap trap = m_step->Classify(at, /*ownBreakpoint=*/false);
    if (trap != debug::DebugTrap::GuestDebug)
    {
        EndStep(at);
    }
    if (trap == debug::DebugTrap::GuestInt3)
    {
        m_part.DeliverGuestInt3(0, exit.VpContext);
    }
    else if (trap == debug::DebugTrap::GuestDebug || debug::GuestHitToo(at.dr6, at.dr7))
    {
        m_part.DeliverGuestDebugTrap(0, exit.VpException.ExceptionParameter);
    }
    return true;
}

bool Vmm::ApplyResume(GdbServer::Resume r)
{
    switch (r)
    {
    case GdbServer::Resume::Detach:
        std::printf("[vmm] gdb: client detached, the guest runs on without a debugger\n");
        std::fflush(stdout);
        m_gdb->SetArmed(false); // a client that just vanished left them in
        m_gdb.reset();
        m_part.SetTrapFlag(0, false);
        return false;
    case GdbServer::Resume::Step:
        if (m_gdb->RipAtBreakpoint(0))
        {
            m_gdb->StepOffBegin(0); // lift the 0xCC under RIP
        }
        BeginStep();
        return true;
    case GdbServer::Resume::Continue:
    default:
        if (m_gdb->RipAtBreakpoint(0))
        {
            // Single-step off the planted 0xCC, then free-run.
            m_gdb->StepOffBegin(0);
            m_continueAfterStepOff = true;
            BeginStep();
        }
        else
        {
            m_part.SetTrapFlag(0, false);
        }
        return true;
    }
}

Vmm::~Vmm()
{
    g_activeVmm = nullptr;
    m_stop.store(true);
    m_part.CancelRun(0);
    // Stop the window before guest memory is torn down — FbWindow
    // holds a raw pointer into the guest RAM framebuffer region.
    m_window.Stop();
    // The stdin reader is parked in a blocking getchar() that m_stop
    // can't interrupt; detach it (it dies with the process) rather
    // than hang the dtor on join(). The timer/watchdog threads poll
    // m_stop and exit promptly, so they are joined.
    if (m_stdinThread.joinable())
    {
        m_stdinThread.detach();
    }
    for (std::thread* t : {&m_timerThread, &m_watchdogThread})
    {
        if (t->joinable())
        {
            t->join();
        }
    }
}

void Vmm::SetupVcpu(uint64_t entry, uint64_t mbInfoGpa)
{
    // Multiboot2 machine state: 32-bit protected mode, paging OFF,
    // flat 4 GiB segments, EAX=magic, EBX=&mbi. boot.S takes it from
    // here (its own GDT, long-mode bringup, higher-half map).
    WHV_REGISTER_NAME n[16];
    WHV_REGISTER_VALUE v[16];
    int i = 0;

    auto reg = [&](WHV_REGISTER_NAME name, uint64_t val)
    {
        n[i] = name;
        v[i] = {};
        v[i].Reg64 = val;
        ++i;
    };
    auto seg = [&](WHV_REGISTER_NAME name, uint16_t sel, bool code)
    {
        n[i] = name;
        v[i] = {};
        WHV_X64_SEGMENT_REGISTER s = {};
        s.Base = 0;
        s.Limit = 0xFFFFFFFF;
        s.Selector = sel;
        s.SegmentType = code ? 0xB : 0x3; // exec/read vs read/write
        s.NonSystemSegment = 1;
        s.Present = 1;
        s.Default = 1;     // 32-bit
        s.Granularity = 1; // 4 KiB → limit is in pages
        v[i].Segment = s;
        ++i;
    };

    reg(WHvX64RegisterCr0, 0x00000011); // PE | ET, PG=0
    reg(WHvX64RegisterCr3, 0);
    reg(WHvX64RegisterCr4, 0);
    reg(WHvX64RegisterEfer, 0);
    reg(WHvX64RegisterRflags, 0x2); // reserved bit, IF=0
    reg(WHvX64RegisterRip, entry);
    reg(WHvX64RegisterRsp, 0x7000); // boot.S installs its own
    reg(WHvX64RegisterRax, kMultiboot2BootloaderMagic);
    reg(WHvX64RegisterRbx, mbInfoGpa);
    seg(WHvX64RegisterCs, 0x08, true);
    seg(WHvX64RegisterDs, 0x10, false);
    seg(WHvX64RegisterEs, 0x10, false);
    seg(WHvX64RegisterFs, 0x10, false);
    seg(WHvX64RegisterGs, 0x10, false);
    seg(WHvX64RegisterSs, 0x10, false);

    m_part.SetRegisters(0, n, i, v);
}

void Vmm::HandleIoPort(const WHV_RUN_VP_EXIT_CONTEXT& exit)
{
    const auto& io = exit.IoPortAccess;
    const uint16_t port = static_cast<uint16_t>(io.PortNumber);
    const bool isCom1 = m_com1.Handles(port);
    const bool isPit = m_pit.Handles(port);
    const bool isPs2 = (port == 0x60 || port == 0x64);

    uint64_t rax = io.Rax;
    if (io.AccessInfo.IsWrite)
    {
        const uint32_t val = static_cast<uint32_t>(rax);
        if (isCom1)
        {
            m_com1.Out(port, val);
            if (port == Serial16550::kBase)
            {
                m_lastTxNs.store(HostNanos());
            }
        }
        else if (isPit)
        {
            m_pit.Out(port, val);
        }
        else if (isPs2)
        {
            m_ps2.Out(port, static_cast<uint8_t>(val));
        }
        // Unclaimed port writes are dropped (no bus decoder).
        // GAP: no PCI bus model or vPCI device assignment -- 0xCF8/0xCFC is
        // unclaimed, so reads take the all-ones path below and the guest sees
        // an empty bus; no ECAM/MCFG, BAR sizing, MSI/MSI-X, and the WHP vPCI
        // API (ProbeVpciSupport) is never called. Revisit when
        // tools/vmm/probe-vpci.ps1 passes and a WHvCreateVpciDevice trial
        // returns S_OK (wiki/tooling/Windows-VMM.md,
        // wiki/tooling/Hardware-Passthrough.md#route-b).
    }
    else
    {
        uint32_t val = 0xFFFFFFFFu;
        if (isCom1)
        {
            val = m_com1.In(port);
        }
        else if (isPit)
        {
            val = m_pit.In(port);
            if (m_log.mode() == RecMode::Record && m_pit.TakeCh2ExpireEdge())
            {
                m_log.Put(m_trace.total(), EvKind::Pit2Expire, 0);
            }
        }
        else if (isPs2)
        {
            val = m_ps2.In(port);
        }
        const uint32_t bytes = io.AccessInfo.AccessSize;
        uint64_t mask = (bytes >= 4) ? 0xFFFFFFFFull : ((1ull << (bytes * 8)) - 1);
        rax = (rax & ~mask) | (val & mask);
    }

    WHV_REGISTER_NAME n[2] = {WHvX64RegisterRax, WHvX64RegisterRip};
    WHV_REGISTER_VALUE vv[2] = {};
    vv[0].Reg64 = rax;
    vv[1].Reg64 = exit.VpContext.Rip + exit.VpContext.InstructionLength;
    m_part.SetRegisters(0, n, 2, vv);
}

void Vmm::StartHelperThreads()
{
    m_lastTxNs.store(HostNanos());

    // In replay the inputs come from the log, not the host — the
    // pump (in the run loop) feeds them at the recorded exit-seq.
    if (m_log.mode() == RecMode::Replay)
    {
        return;
    }

    // Host stdin -> COM1 RX (DeliverSerial logs the byte + raises
    // IRQ4 through the record-aware funnel).
    m_stdinThread = std::thread(
        [this]
        {
            while (!m_stop.load())
            {
                int c = std::getchar();
                if (c == EOF)
                {
                    break;
                }
                DeliverSerial(static_cast<uint8_t>(c));
            }
        });

    // PIT channel-0 periodic IRQ0 — only live if the kernel fell
    // back from the LAPIC timer (g_pit_fallback_active).
    m_timerThread = std::thread(
        [this]
        {
            while (!m_stop.load())
            {
                uint64_t periodNs = m_pit.Channel0PeriodNs();
                if (periodNs == 0)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                    continue;
                }
                std::this_thread::sleep_for(std::chrono::nanoseconds(periodNs));
                RaiseGuestLine(0); // PIT = ISA IRQ0
            }
        });

    // Idle watchdog (opt-in via --idle, for headless/CI). A healthy
    // guest idle-HLTs between timer ticks but produces serial output
    // as it boots; prolonged COM1 silence in a headless run means
    // wedged. Disabled by default so an interactive shell parked at
    // a prompt is never killed.
    if (m_cfg.idleSecs == 0)
    {
        return;
    }
    m_watchdogThread = std::thread(
        [this]
        {
            const uint64_t idleNs = uint64_t(m_cfg.idleSecs) * 1000000000ull;
            while (!m_stop.load())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                if (HostNanos() - m_lastTxNs.load() > idleNs)
                {
                    std::printf("\n[vmm] COM1 idle %us — breaking run "
                                "(guest wedged or halted)\n",
                                m_cfg.idleSecs);
                    std::fflush(stdout);
                    m_stop.store(true);
                    m_part.CancelRun(0);
                    return;
                }
            }
        });
}

// Runs on the vCPU thread before each entry into the guest, so nothing else
// touches the vCPU while control changes hands. Returns false when the loop
// has to look again before it runs the guest.
bool Vmm::SyncDebugOwner()
{
    const bool hostOwns = HostAttachOwnsDebug();
    if (hostOwns != m_hostOwnsDebug)
    {
        m_hostOwnsDebug = hostOwns;
        EndStep(DbgExitState({})); // of the losing side
        m_continueAfterStepOff = false;
        if (m_gdb)
        {
            m_gdb->SetArmed(!hostOwns);
        }
        m_hostBridge->SetArmed(hostOwns);
    }
    if (debug::HoldForGdbClient(m_gdb != nullptr, m_gdb && m_gdb->attached(), hostOwns))
    {
        // Before the first instruction, so the client can plant boot
        // breakpoints (the QEMU `-S` flow VS expects), or where the guest
        // is when the host bridge released it.
        if (!m_gdb->WaitForConnection([this] { return m_stop.load() || HostAttachOwnsDebug(); }))
        {
            return false;
        }
        ApplyResume(m_gdb->ServeStopped(5));
    }
    m_part.SetDebugExits(debug::WantDebugExits(m_gdb != nullptr, hostOwns, m_step->LateExpected()));
    return true;
}

int Vmm::Run()
{
    std::printf("[vmm] booting DuetOS guest (1 vCPU, %llu MiB)\n", (unsigned long long)(m_cfg.ramBytes >> 20));
    std::fflush(stdout);

    // Open the framebuffer window before the vCPU loop so the kernel
    // can render to it from the first frame. The close callback sets
    // m_stop, which the exit loop checks at the top of each iteration.
    if (!m_cfg.noWindow)
    {
        InputSink sink;
        sink.onKey = [this](uint32_t vk, bool down, bool ext)
        {
            auto s = VkToSet1(vk, down, ext);
            if (!s.empty())
            {
                m_ps2.PushKey(s.data(), s.size());
            }
        };
        sink.onMouse = [this](int dx, int dy, uint32_t btn, int wheel)
        {
            auto p = MousePacket(dx, dy, btn, wheel, /*intelliMouse=*/false);
            m_ps2.PushAux(p.data(), p.size());
        };
        m_window.Start(m_mem->FramebufferHost(), m_cfg.fbW * 4, m_cfg.fbW, m_cfg.fbH, "DuetOS - booting", sink,
                       [this] { m_stop.store(true); });
    }

    StartHelperThreads();

    // --break: halt under a native VS attach now that construction is
    // complete and both debug channels are ready — the GDB stub (if
    // --gdb) is already listening so the second VS instance can attach
    // to tcp:<port>, and g_activeVmm is set so the vmm_dbg:: bridge
    // resolves guest symbols (neither was true at the old main()
    // break). For SOURCE-LEVEL kernel debugging via the stub, just
    // continue past this break; do NOT call vmm_dbg::Claim() — Claim()
    // routes #BP/#DB to the host bridge's __debugbreak (VMM host code)
    // and starves the stub. After Claim() the guest starts without
    // waiting for a gdb client. IsDebuggerPresent gates the trap.
    if (m_cfg.breakAtStart)
    {
        if (IsDebuggerPresent())
        {
            std::printf("[vmm] --break: halting after construction "
                        "(%svmm_dbg:: bridge live)\n",
                        m_gdb ? "GDB stub listening, " : "");
            std::fflush(stdout);
            __debugbreak();
        }
        else
        {
            std::printf("[vmm] --break: no debugger attached, "
                        "continuing\n");
            std::fflush(stdout);
        }
    }

    auto dumpFatal = [&]
    {
        std::string t;
        DumpTrace(t);
        std::printf("[vmm] exit-trace (last <= %u exits):\n%s", ExitTrace::kCap, t.empty() ? "  (none)\n" : t.c_str());
        std::fflush(stdout);
    };

    uint64_t haltSpins = 0;
    for (;;)
    {
        if (m_stop.load())
        {
            return 0;
        }
        if (!SyncDebugOwner())
        {
            continue;
        }
        WHV_RUN_VP_EXIT_CONTEXT exit = m_part.Run(0);
        RecordExit(exit);
        RefreshGuestView(kernel, *this);
        if (m_hostOwnsDebug)
        {
            if (!m_step->Armed()) // else the lifted one must stay lifted until its #DB
            {
                m_hostBridge->PlantPending();
            }
        }
        else if (m_gdb)
        {
            m_gdb->PlantPending();
        }
        PumpReplay(); // feed recorded inputs due at this exit-seq
        switch (exit.ExitReason)
        {
        case WHvRunVpExitReasonX64IoPortAccess:
            if (exit.IoPortAccess.AccessInfo.StringOp)
            {
                std::printf("\n[vmm] string I/O port 0x%x "
                            "unimplemented\n",
                            exit.IoPortAccess.PortNumber);
                dumpFatal();
                return 2;
            }
            HandleIoPort(exit);
            haltSpins = 0;
            break;

        case WHvRunVpExitReasonMemoryAccess:
        {
            const uint64_t gpa = exit.MemoryAccess.Gpa;
            MmioDevice* dev = nullptr;
            if (m_ioapic.Handles(gpa))
            {
                dev = &m_ioapic;
            }
            else if (m_absentTpm.Handles(gpa))
            {
                dev = &m_absentTpm;
            }
            if (dev != nullptr)
            {
                EmulateMmio(m_part, 0, exit.MemoryAccess, *dev);
                haltSpins = 0;
                break;
            }
            std::printf("\n[vmm] unhandled MMIO @ 0x%llx rip=%s\n", (unsigned long long)gpa,
                        m_symbols.Symbolize(exit.VpContext.Rip).c_str());
            dumpFatal();
            return 1;
        }

        case WHvRunVpExitReasonX64Halt:
            // The LAPIC timer (WHP-emulated) or an IOAPIC-routed
            // line wakes the guest; just resume. If nothing is
            // arming interrupts the run spins here — back off so the
            // idle watchdog can fire instead of pinning a core.
            if (++haltSpins > 4096)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            break;

        case WHvRunVpExitReasonException:
        {
            // Arbiter: if the host-attach session has claimed ownership,
            // give it first crack.  HandleHostStop returns true for #BP/#DB
            // and blocks until the host calls Step() or Run().  Any other
            // exception type returns false, falling through to the GDB stub.
            if (m_hostOwnsDebug)
            {
                if (HandleHostStop(*this, exit))
                {
                    haltSpins = 0;
                    break;
                }
                // Fall through to legacy handling if arbiter declined.
            }

            const uint8_t et = exit.VpException.ExceptionType;
            if (!m_gdb)
            {
                if (PassTrapOn(exit))
                {
                    haltSpins = 0;
                    break;
                }
                std::printf("\n[vmm] exception %u with no debugger "
                            "rip=%s\n",
                            et, m_symbols.Symbolize(exit.VpContext.Rip).c_str());
                dumpFatal();
                return 1;
            }
            // A guest-originated int3 (the kernel's traps self-test, or any
            // in-kernel KBP probe) would never reach the kernel's handler,
            // because every #BP exits while a debugger is attached. It
            // surfaces to the client as a one-shot SIGTRAP AND goes to that
            // handler when the client resumes (continue, step, or detach
            // alike). Asked before StepOffEnd(): an int3 that ran where a
            // breakpoint was lifted for a step is the guest's own.
            const debug::DebugExit at = DbgExitState(exit);
            const debug::DebugTrap trap = m_step->Classify(at, m_gdb->OwnsBreakpoint(at.rip));
            const bool guestInt3 = trap == debug::DebugTrap::GuestInt3;
            const bool guestHit = et == 1 && debug::GuestHitToo(at.dr6, at.dr7);
            EndStep(at);
            if (trap == debug::DebugTrap::LateStep && !guestHit)
            {
                haltSpins = 0;
                break; // gdb has long been told how that step ended
            }
            m_gdb->StepOffEnd(); // re-plant a lifted 0xCC
            if (m_continueAfterStepOff)
            {
                m_continueAfterStepOff = false;
                if (trap == debug::DebugTrap::OwnStep && !guestHit)
                {
                    // Finished stepping off a breakpoint for `continue`.
                    ApplyResume(GdbServer::Resume::Continue);
                    haltSpins = 0;
                    break;
                }
            }
            if (guestInt3)
            {
                m_part.DeliverGuestInt3(0, exit.VpContext);
            }
            // gdb sent `c` or `s` and says nothing until it hears of the stop.
            constexpr int kSigTrap = 5;
            m_gdb->SendStopReply(kSigTrap);
            const GdbServer::Resume r = m_gdb->ServeStopped(kSigTrap);
            ApplyResume(r); // Detach drops m_gdb and free-runs
            haltSpins = 0;
            break;
        }

        case WHvRunVpExitReasonX64InterruptWindow:
            break;

        case WHvRunVpExitReasonCanceled:
            // Three callers can drive Canceled:
            //   (1) m_stop.store(true) + CancelRun — clean shutdown
            //       (window close, /quit, helper-thread fatal). Fall
            //       through to the existing return below.
            //   (2) GdbServer's async-interrupt watcher consuming a
            //       `\x03` from gdb (VS Pause / Break-All). The watcher
            //       sets IrqPending before calling CancelRun, so we
            //       can distinguish the two. Send the proactive S05
            //       stop reply gdb is waiting for after `c`, then
            //       enter ServeStopped just like a #BP exit would.
            //   (3) vmm_dbg::Claim()/Release(): nothing to do here, the
            //       top of the loop acts on it.
            if (m_gdb && m_gdb->IrqPending())
            {
                m_gdb->ClearIrqPending();
                EndStep(DbgExitState(exit)); // the pause can come in the middle of one
                m_gdb->StepOffEnd();
                m_continueAfterStepOff = false;
                m_gdb->SendStopReply(5);
                ApplyResume(m_gdb->ServeStopped(5));
                haltSpins = 0;
                break;
            }
            break; // m_stop is checked at the top of the loop

        default:
            std::printf("\n[vmm] unexpected exit %d rip=%s\n", (int)exit.ExitReason,
                        m_symbols.Symbolize(exit.VpContext.Rip).c_str());
            dumpFatal();
            return 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Keepalive table — prevents MSVC /OPT:REF from stripping vmm_dbg::*
// symbols that are only ever called from the VS Immediate window (i.e.
// never from a normal call-graph edge the linker can see).
// ---------------------------------------------------------------------------
namespace
{
volatile void* const g_vmmDbgKeepalive[] = {
    reinterpret_cast<volatile void*>(&vmm_dbg::ReadQ),
    reinterpret_cast<volatile void*>(&vmm_dbg::ReadD),
    reinterpret_cast<volatile void*>(&vmm_dbg::ReadW),
    reinterpret_cast<volatile void*>(&vmm_dbg::ReadB),
    reinterpret_cast<volatile void*>(&vmm_dbg::WriteQ),
    reinterpret_cast<volatile void*>(&vmm_dbg::WriteD),
    reinterpret_cast<volatile void*>(&vmm_dbg::WriteW),
    reinterpret_cast<volatile void*>(&vmm_dbg::WriteB),
    reinterpret_cast<volatile void*>(&vmm_dbg::Sym),
    reinterpret_cast<volatile void*>(&vmm_dbg::Dump),
    // Layer C — host-attach session control
    reinterpret_cast<volatile void*>(&vmm_dbg::Claim),
    reinterpret_cast<volatile void*>(&vmm_dbg::Release),
    reinterpret_cast<volatile void*>(&vmm_dbg::Bp),
    reinterpret_cast<volatile void*>(&vmm_dbg::Clr),
    reinterpret_cast<volatile void*>(&vmm_dbg::Step),
    reinterpret_cast<volatile void*>(&vmm_dbg::Run),
};
} // namespace

} // namespace duetos::vmm
