#pragma once

#include "util/types.h"
#include "web/css.h"
#include "web/dom.h"

/*
 * DuetOS browser: the colour behind a web page.
 *
 * A page is drawn on a canvas that is white unless the page says otherwise,
 * with the engine's black default text on it. It is never the browser's own
 * (dark) window colour: a page that sets no colours at all must stay legible.
 * The page chooses the canvas through its root element: the background of
 * <html>, or of <body> when <html> has none (CSS Backgrounds 3, section 2.11.2).
 * The canvas takes that colour over its whole area, past the end of the
 * content too.
 *
 * Pure: reads the DOM and the computed styles, allocates nothing.
 */

namespace duetos::apps::browser
{

constexpr duetos::web::Color kPageCanvasDefault{255, 255, 255, 255};

// Canvas colour for the page, always opaque: a translucent root background is
// blended over the white default. `doc` is the document node. The parser adds
// no implied elements, so a page may have no <html> (then <body> is looked
// for directly under the document) or neither.
inline duetos::web::Color PageCanvasColor(const duetos::web::Node* doc, const duetos::web::StyleMap& styles)
{
    using duetos::web::Color;
    using duetos::web::ComputedStyle;
    if (doc == nullptr)
        return kPageCanvasDefault;
    const duetos::web::Node* html = doc->FirstChildByTag("html");
    const duetos::web::Node* body = ((html != nullptr) ? html : doc)->FirstChildByTag("body");
    Color picked{0, 0, 0, 0};
    const ComputedStyle* hs = (html != nullptr) ? styles.Get(html) : nullptr;
    const ComputedStyle* bs = (body != nullptr) ? styles.Get(body) : nullptr;
    if (hs != nullptr && hs->backgroundColor.a != 0)
        picked = hs->backgroundColor;
    else if (bs != nullptr)
        picked = bs->backgroundColor;
    if (picked.a == 0)
        return kPageCanvasDefault;
    const duetos::u32 a = picked.a;
    const duetos::u32 inv = 255u - a;
    return Color{static_cast<duetos::u8>((picked.r * a + kPageCanvasDefault.r * inv) / 255u),
                 static_cast<duetos::u8>((picked.g * a + kPageCanvasDefault.g * inv) / 255u),
                 static_cast<duetos::u8>((picked.b * a + kPageCanvasDefault.b * inv) / 255u), 255};
}

} // namespace duetos::apps::browser
