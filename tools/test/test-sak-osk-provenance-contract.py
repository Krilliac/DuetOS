#!/usr/bin/env python3
"""Secure Attention Key: on-screen-keyboard provenance, and no logging under g_input_lock.

Static contract for two rules that host tests cannot see from the wiring side:

1. The on-screen keyboard is typed with the pointer, and the mouse queue has
   no provenance (the drsh desktop channel feeds it). Its key events must be
   tagged `kKeySourceOnScreen` by the kernel sink, so `SakFilter` never turns
   an on-screen Ctrl+Alt+Del into the Secure Attention Key and the secure
   screen ignores them. While the secure screen is up the mouse reader still
   hands a button release to the on-screen keyboard, so a key pressed there
   before the screen came up is let go.
   (Behaviour: tests/host/test_lg_osk_sak.cpp, test_lg_secure_attention.cpp.)

2. `g_input_lock` is taken on the klog path (ShellRedrawAfterLogLine ->
   ShellEchoInputMasked), so nothing may log or write the console while it is
   held: no KLOG_*, ConsoleWrite*, SerialWrite* or Prompt() inside a guarded
   scope in kernel/shell, nor in the ShellMux helpers and console_mux
   functions that run under it.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


fails = []

# --- 1. provenance -----------------------------------------------------------
kbd = read("kernel/drivers/input/ps2kbd.h")
osk = read("kernel/drivers/video/osk.cpp")
flt = read("kernel/drivers/input/secure_attention_key.h")
pol = read("kernel/security/secure_attention_policy.h")
tasks = read("kernel/core/boot_tasks.cpp")

src_enum = read("kernel/drivers/input/input_source.h")


def source_value(const: str, member: str):
    """Numeric value of a kKeySource* constant: a plain u8 literal, or an
    InputSource enumerator (KeyEvent::source is typed InputSource since L07)."""
    m = re.search(r"inline constexpr u8 " + const + r" = (\d+);", kbd)
    if m:
        return m.group(1)
    if not re.search(r"inline constexpr InputSource " + const + r" = InputSource::" + member + r";", kbd):
        return None
    e = re.search(r"enum class InputSource : u8\s*\{(.*?)\};", src_enum, re.S)
    v = re.search(r"\b" + member + r"\s*=\s*(\d+)\s*,", e.group(1)) if e else None
    return v.group(1) if v else None


if source_value("kKeySourceOnScreen", "OnScreen") in (None, "0"):
    fails.append("ps2kbd.h: kKeySourceOnScreen must exist and differ from kKeySourceLocal (0)")

sink = re.search(r"\nvoid DefaultKernelOskSink\(.*?\n}\n", osk, re.S)
if not sink:
    fails.append("osk.cpp: DefaultKernelOskSink not found")
else:
    body = sink.group(0)
    tag = body.find("ke.source = input::kKeySourceOnScreen;")
    inject = body.find("input::KeyboardInjectEvent(ke);")
    # Merged form (L07 line attribution): the sink injects exactly what the
    # pure conversion OskToKeyEvent built, and that conversion turns every
    # Local-line key into OnScreen (a Remote-line key stays Remote), so no
    # OSK key reaches the queue as a local keyboard key.
    conv_src = read("kernel/drivers/video/osk_key_event.h")
    conv = re.search(r"constexpr input::KeyEvent OskToKeyEvent\(const OskEmittedKey& ev\) noexcept\n\{.*?\n\}\n", conv_src, re.S)
    conv_tags = conv is not None and conv.group(0).count("ke.source =") == 1 and (
        "ke.source = ev.source == input::InputSource::Local ? input::kKeySourceOnScreen : ev.source;" in conv.group(0)
    )
    built = body.find("const input::KeyEvent ke = OskToKeyEvent(ev);")
    via_conversion = conv_tags and 0 <= built < inject and body.count("ke.source") == 0
    if inject < 0 or not ((0 <= tag < inject) or via_conversion):
        fails.append("osk.cpp: DefaultKernelOskSink must tag the event kKeySourceOnScreen before injecting it")
    if body.count("KeyboardInjectEvent(") != 1:
        fails.append("osk.cpp: DefaultKernelOskSink must have exactly one inject call (the tagged one)")
# The sink is the only injector in the file.
if osk.count("KeyboardInjectEvent(") != 1:
    fails.append("osk.cpp: a second KeyboardInjectEvent call would bypass the on-screen source tag")

if "const bool local = ev.source == kKeySourceLocal;" not in flt:
    fails.append("secure_attention_key.h: the filter must key the chord on kKeySourceLocal (not on '!= remote')")
if "source != kKeySourceLocal" not in pol:
    fails.append("secure_attention_policy.h: the secure screen must act on kKeySourceLocal keys only")

# The broker's GUI prompt on the secure screen takes local keys only: the
# check sits before every key the prompt acts on.
brk = read("kernel/security/broker.cpp")
if "return !prompt_on_secure_screen || source == duetos::drivers::input::kKeySourceLocal;" not in pol:
    fails.append("secure_attention_policy.h: SecurePromptActsOnKey must pass local keys only on the secure screen")
gui = re.search(r"\nbool DefaultPromptGui\(.*?\n}\n", brk, re.S)
if not gui:
    fails.append("broker.cpp: DefaultPromptGui not found")
else:
    body = gui.group(0)
    check = body.find("if (!SecurePromptActsOnKey(view.secure, ev.source))\n            continue;")
    first_key = body.find("if (ev.code ==")
    if check < 0 or first_key < 0 or check > first_key:
        fails.append("broker.cpp: DefaultPromptGui must drop non-local keys on the secure screen before acting on any key")

# The deferred-prompt wake-up is not a key. Untagged it would be a local
# event with no modifiers, which the filter reads as "Ctrl or Alt up": any
# process filing an elevation request could then re-arm a held chord.
if source_value("kKeySourceInternal", "Internal") in (None, "0"):
    fails.append("ps2kbd.h: kKeySourceInternal must exist and differ from kKeySourceLocal (0)")
wake = re.search(r"KeyEvent wake\{\};(.*?)KeyboardInjectEvent\(wake\);", brk, re.S)
if not wake or "wake.source = duetos::drivers::input::kKeySourceInternal;" not in wake.group(1):
    fails.append("broker.cpp: the deferred-prompt wake event must be tagged kKeySourceInternal before it is injected")

# Compose coherence: a secure-screen paint written straight to the live
# framebuffer is invisible to the compositor's content diff, and the desktop
# compose that follows leaves it on screen. Every paint is a composed frame
# and the owner that takes the framebuffer back repaints every pixel.
# (Pixels: tools/test/sak-smoke.sh; call order: test_lg_broker_sak_prompt.cpp.)
sak = read("kernel/security/secure_attention.cpp")
composed = re.search(r"\nvoid SecureScreenPaintComposed\(.*?\n}\n", sak, re.S)
if not composed:
    fails.append("secure_attention.cpp: SecureScreenPaintComposed not found")
else:
    body = composed.group(0)
    order = [body.find(t) for t in ("FramebufferBeginCompose();", "paint(ctx);", "FramebufferEndCompose();", "FramebufferPresent();")]
    if min(order) < 0 or order != sorted(order):
        fails.append("secure_attention.cpp: SecureScreenPaintComposed must be BeginCompose, paint, EndCompose, Present")
if "SecureScreenPaintComposed(p.paint, p.ctx);" not in sak:
    fails.append("secure_attention.cpp: SecureAttentionRepaint must paint through SecureScreenPaintComposed")
run = re.search(r"\nSakResult SecureAttentionRun\(\)\n\{.*?\n}\n", sak, re.S)
if not run:
    fails.append("secure_attention.cpp: SecureAttentionRun not found")
else:
    body = run.group(0)
    if "PaintMenu(&view);" in body:
        fails.append("secure_attention.cpp: SecureAttentionRun paints the menu straight to the live framebuffer")
    swap_out = body.find("(void)SecureScreenSwapPainter(SecureScreenPainter{});")
    force = body.find("SecureScreenForceFullRepaint();", swap_out)
    restore = body.find("DesktopCompose(", swap_out)
    if swap_out < 0 or force < 0 or restore < 0 or force > restore:
        fails.append("secure_attention.cpp: leaving the secure screen must force a full repaint before the desktop compose")
    gate_force = body.find("SecureScreenForceFullRepaint();")
    gate_paint = body.find("duetos::core::LoginRepaint();")
    if gate_force < 0 or gate_paint < 0 or gate_force > gate_paint:
        fails.append("secure_attention.cpp: the login gate repaint must be a full repaint")
if gui:
    body = gui.group(0)
    if re.search(r"(?<![\w&])PaintGuiPrompt\(view\);", body):
        fails.append("broker.cpp: DefaultPromptGui paints straight to the live framebuffer")
    if "SecureScreenPaintComposed(&PaintGuiPromptThunk, &view);" not in body:
        fails.append("broker.cpp: DefaultPromptGui must paint through SecureScreenPaintComposed")
    swap_back = body.find("(void)SecureScreenSwapPainter(prev);")
    force = body.find("SecureScreenForceFullRepaint();", swap_back)
    if swap_back < 0 or force < 0:
        fails.append("broker.cpp: the prompt must force a full repaint before it hands the secure screen back")
    # RunPrompt then gives the screen to its next owner, for every way out of the prompt.
    runner = re.search(r"\nPromptResult RunPrompt\(.*?\n}\n", brk, re.S)
    body = runner.group(0) if runner else ""
    panel_down = body.find("__atomic_store_n(&g_gui_prompt_active, false")
    order = [body.find("DefaultPromptGui(reason"), panel_down, body.find("DesktopCompose(", panel_down)]
    if min(order) < 0 or order != sorted(order):
        fails.append("broker.cpp: RunPrompt must compose the next screen once the panel is down")

# The release is handed over before the one early return that keeps every
# whole-screen surface's packets from the desktop.
release = tasks.find("osk_released = duetos::drivers::video::OskHandleMouse(cx, cy, false, true);")
screen_return = tasks.find("if (duetos::drivers::video::OverlayTakesScreen(on))")
if release < 0 or screen_return < release or "if (release_edge && pointer.left.HeldBy(OverlaySurface::Osk)" not in tasks[:release]:
    fails.append("boot_tasks.cpp: with the secure screen up, a button release must still reach the on-screen keyboard")

# --- 2. nothing logs under g_input_lock --------------------------------------
LOGGING = re.compile(r"\b(KLOG_\w+|KLog\w*|ConsoleWrite\w*|SerialWrite\w*|Prompt)\s*\(")
GUARD = "SpinLockGuard input_guard(g_input_lock);"


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def scope_after(text, pos):
    """Text from `pos` to the brace that closes the enclosing block."""
    depth = 0
    for i in range(pos, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            if depth == 0:
                return text[pos:i]
            depth -= 1
    return text[pos:]


guards = 0
for path in sorted((ROOT / "kernel/shell").glob("*.cpp")):
    text = strip_comments(path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n"))
    pos = 0
    while True:
        pos = text.find(GUARD, pos)
        if pos < 0:
            break
        guards += 1
        held = scope_after(text, pos + len(GUARD))
        hit = LOGGING.search(held)
        if hit:
            line = text.count("\n", 0, pos) + 1
            fails.append(f"{path.name}:{line}: {hit.group(1)}() runs under g_input_lock")
        pos += len(GUARD)
if guards < 10:
    fails.append(f"only {guards} g_input_lock guards found in kernel/shell (expected 10+): the scan went blind")

shell_h = strip_comments(read("kernel/shell/shell.h"))
for fn in ("ShellMuxSaveLive", "ShellMuxLoadLive", "ShellMuxResolveActive", "ShellMuxSwitchLive", "ShellMuxWipeAllHistory"):
    m = re.search(r"\binline [^;{]*\b" + fn + r"\([^{;]*\{", shell_h, re.S)
    if not m:
        fails.append(f"shell.h: {fn} not found (it runs under g_input_lock)")
        continue
    hit = LOGGING.search(scope_after(shell_h, m.end()))
    if hit:
        fails.append(f"shell.h: {fn} calls {hit.group(1)}() and runs under g_input_lock")

mux = strip_comments(read("kernel/drivers/video/console_mux.cpp"))
for fn in ("EnsureInitialized", "LookupOpen", "ConsoleMuxIsSessionOpen", "ConsoleMuxSetActiveSession", "ConsoleMuxGetSession"):
    m = re.search(r"\n[\w:\*& ]+\b" + fn + r"\([^{;]*\)\n\{", mux)
    if not m:
        fails.append(f"console_mux.cpp: {fn} not found (it runs under g_input_lock)")
        continue
    hit = LOGGING.search(scope_after(mux, m.end()))
    if hit:
        fails.append(f"console_mux.cpp: {fn} calls {hit.group(1)}() and runs under g_input_lock")

for f in fails:
    print("FAIL:", f)
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
