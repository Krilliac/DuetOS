#include "apps/browser/dock_surface.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::apps::browser
{
using duetos::drivers::video::app_widgets::Rect;

// Geometry + state-machine self-test for DockSurface. No rendering.
void DockSurfaceSelfTest()
{
    auto fail = [](duetos::u32 c)
    {
        arch::SerialWrite("[dock-selftest] FAIL check=");
        arch::SerialWriteHex(c);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, c);
    };

    const Rect client{0, 0, 1000, 600};

    // 1: gutter hits per edge, miss in the middle.
    if (DockSurface::GutterHit(client, 5, 300) != DockEdge::Left)
    {
        fail(1);
        return;
    }
    if (DockSurface::GutterHit(client, 995, 300) != DockEdge::Right)
    {
        fail(2);
        return;
    }
    if (DockSurface::GutterHit(client, 500, 5) != DockEdge::Top)
    {
        fail(3);
        return;
    }
    if (DockSurface::GutterHit(client, 500, 595) != DockEdge::Bottom)
    {
        fail(4);
        return;
    }
    if (DockSurface::GutterHit(client, 500, 300) != DockEdge::None)
    {
        fail(5);
        return;
    }

    // 2: docked-right surface takes ~34% width on the right; content takes the rest.
    DockSurface d;
    d.mode = DockMode::Docked;
    d.edge = DockEdge::Right;
    const Rect sr = d.SurfaceRect(client);
    const Rect cr = d.ContentRect(client);
    if (sr.w != 340 || sr.x != 660 || sr.h != 600)
    {
        fail(6);
        return;
    }
    if (cr.w != 660 || cr.x != 0)
    {
        fail(7);
        return;
    }

    // 3: floating surface leaves content == client (overlay, no reflow).
    DockSurface f;
    f.mode = DockMode::Floating;
    f.floatRect = Rect{700, 400, 250, 180};
    const Rect fcr = f.ContentRect(client);
    if (fcr.w != client.w || fcr.h != client.h)
    {
        fail(8);
        return;
    }

    // 4: drag into the left gutter then release => Docked Left.
    DockSurface g;
    g.Summon(client); // Floating
    g.DragBegin();
    g.DragUpdate(client, 5, 300);
    if (g.hoverEdge != DockEdge::Left)
    {
        fail(9);
        return;
    }
    g.DragEnd(client);
    if (g.mode != DockMode::Docked || g.edge != DockEdge::Left)
    {
        fail(10);
        return;
    }

    // 5: dragging a docked surface to the middle pops it back to Floating.
    g.DragBegin();
    g.DragUpdate(client, 500, 300);
    g.DragEnd(client);
    if (g.mode != DockMode::Floating)
    {
        fail(11);
        return;
    }

    // 6: live drag-snap preview rect + snap threshold hysteresis (enter <24, hold <40, release >=40).
    g.DragBegin();
    if (g.SnapPreviewRect(client).w != 0u)
    {
        fail(12);
        return;
    }
    g.DragUpdate(client, 10, 300); // enter Left
    const Rect pLeft = g.SnapPreviewRect(client);
    if (g.hoverEdge != DockEdge::Left || pLeft.x != 0u || pLeft.w != 340u || pLeft.h != 600u)
    {
        fail(13);
        return;
    }
    g.DragUpdate(client, 32, 300); // within hysteresis band [24, 40) -> stays Left
    if (g.hoverEdge != DockEdge::Left || g.SnapPreviewRect(client).w != 340u)
    {
        fail(14);
        return;
    }
    g.DragUpdate(client, 48, 300); // past exit threshold -> clears preview
    if (g.hoverEdge != DockEdge::None || g.SnapPreviewRect(client).w != 0u)
    {
        fail(15);
        return;
    }
    g.DragUpdate(client, 500, 590); // enter Bottom
    const Rect pBot = g.SnapPreviewRect(client);
    if (g.hoverEdge != DockEdge::Bottom || pBot.y != 420u || pBot.h != 180u || pBot.w != 1000u)
    {
        fail(16);
        return;
    }
    g.DragEnd(client);
    if (g.mode != DockMode::Docked || g.edge != DockEdge::Bottom || g.ContentRect(client).h != 420u)
    {
        fail(17);
        return;
    }

    // 7: docked panel resize + combined multi-surface viewport reflow.
    g.ResizeDockedByDelta(client, 60); // 180 + 60 = 240 (40%)
    if (g.SurfaceRect(client).h != 240u || g.ContentRect(client).h != 360u)
    {
        fail(18);
        return;
    }
    DockSurface rightSide;
    rightSide.mode = DockMode::Docked;
    rightSide.edge = DockEdge::Right;
    rightSide.SetDockedSizePct(25u);
    const Rect combined = DockSurface::ReflowContentRect(client, rightSide, g);
    if (combined.w != 750u || combined.h != 360u)
    {
        fail(19);
        return;
    }

    // 8: Assistant panel chip bar, transcript, scrollbar, input pill & send button hit-testing.
    DockSurface ask;
    ask.SummonWithSize(client, kAssistantFloatWidthPct, kAssistantFloatHeightPct, kAssistantFloatMinW,
                       kAssistantFloatMinH);
    const Rect askSurf = ask.SurfaceRect(client);
    const Rect c0 = AssistantChipRect(askSurf, 0u);
    const Rect c3 = AssistantChipRect(askSurf, 3u);
    const Rect tr = AssistantTranscriptRect(askSurf);
    const Rect pill = AssistantInputPillRect(askSurf);
    const Rect send = AssistantSendBtnRect(askSurf);
    if (c0.w == 0u || c3.w == 0u || tr.w == 0u || pill.w == 0u || send.w == 0u || tr.y < c0.y + c0.h ||
        pill.y < tr.y + tr.h)
    {
        fail(20);
        return;
    }
    if (AssistantHitTest(ask, client, c0.x + 4u, c0.y + 4u, true).kind != AssistantHitKind::Chip ||
        AssistantHitTest(ask, client, send.x + 4u, send.y + 4u, true).kind != AssistantHitKind::SendBtn ||
        AssistantHitTest(ask, client, pill.x + 8u, pill.y + 8u, true).kind != AssistantHitKind::InputBox)
    {
        fail(21);
        return;
    }

    arch::SerialWrite("[dock-selftest] PASS (gutter hit x4+miss, dock split L/R/B, float overlay, drag-snap+preview+"
                      "hysteresis, resize+reflow, assistant layout)\n");
}

} // namespace duetos::apps::browser
