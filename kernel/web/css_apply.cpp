/*
 * DuetOS — CSS property application: value -> ComputedStyle field.
 *
 * Split out of the cascade engine (css.cpp) so the large flat property
 * dispatch lives in its own translation unit. Each `property: value`
 * pair is matched by name and the parsed value folded into the
 * ComputedStyle. Unknown / unparseable properties are silently ignored
 * (the cascade simply keeps the inherited / initial value).
 */

#include "web/css_internal.h"

#include "util/string.h"

namespace duetos::web
{

namespace
{

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    return duetos::core::StrEqual(a, b);
}

bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

char Lower(char c)
{
    if (c >= 'A' && c <= 'Z')
    {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

// Case-insensitive exact compare ignoring leading/trailing whitespace on `s`.
bool KwEq(const char* s, const char* lit)
{
    if (s == nullptr || lit == nullptr)
    {
        return false;
    }
    while (IsSpace(*s))
    {
        ++s;
    }
    u32 i = 0;
    for (; lit[i] != '\0'; ++i)
    {
        if (Lower(s[i]) != lit[i])
        {
            return false;
        }
    }
    s += i;
    while (IsSpace(*s))
    {
        ++s;
    }
    return *s == '\0';
}

// Split whitespace-separated tokens into caller-provided fixed buffers.
// Returns false if more than `maxToks` tokens are present or any token exceeds
// `tokCap - 1` bytes.
bool SplitTokens(const char* val, char toks[][64], u32 maxToks, u32& countOut)
{
    countOut = 0;
    if (val == nullptr)
    {
        return false;
    }
    const char* p = val;
    while (*p != '\0')
    {
        while (*p != '\0' && IsSpace(*p))
        {
            ++p;
        }
        if (*p == '\0')
        {
            break;
        }
        const char* tb = p;
        while (*p != '\0' && !IsSpace(*p))
        {
            ++p;
        }
        if (countOut >= maxToks)
        {
            return false;
        }
        const u32 n = static_cast<u32>(p - tb);
        if (n >= 64u)
        {
            return false;
        }
        for (u32 i = 0; i < n; ++i)
        {
            toks[countOut][i] = tb[i];
        }
        toks[countOut][n] = '\0';
        ++countOut;
    }
    return true;
}

bool ParseFlexDirectionToken(const char* tok, FlexDirection& out)
{
    if (KwEq(tok, "row"))
    {
        out = FlexDirection::Row;
        return true;
    }
    if (KwEq(tok, "row-reverse"))
    {
        out = FlexDirection::RowReverse;
        return true;
    }
    if (KwEq(tok, "column"))
    {
        out = FlexDirection::Column;
        return true;
    }
    if (KwEq(tok, "column-reverse"))
    {
        out = FlexDirection::ColumnReverse;
        return true;
    }
    return false;
}

bool ParseFlexWrapToken(const char* tok, FlexWrap& out)
{
    if (KwEq(tok, "nowrap"))
    {
        out = FlexWrap::Nowrap;
        return true;
    }
    if (KwEq(tok, "wrap"))
    {
        out = FlexWrap::Wrap;
        return true;
    }
    if (KwEq(tok, "wrap-reverse"))
    {
        out = FlexWrap::WrapReverse;
        return true;
    }
    return false;
}

bool ParseFlexBasisToken(const char* tok, Length& out)
{
    if (KwEq(tok, "auto") || KwEq(tok, "content"))
    {
        out = Length::AutoVal();
        return true;
    }
    return ParseStrictNonNegLength(tok, out);
}

bool ParseGapToken(const char* tok, Length& out)
{
    if (KwEq(tok, "normal"))
    {
        out = Length::Px(0);
        return true;
    }
    return ParseStrictNonNegLength(tok, out);
}

bool ParseOverflowToken(const char* tok, Overflow& out)
{
    if (KwEq(tok, "visible"))
    {
        out = Overflow::Visible;
        return true;
    }
    if (KwEq(tok, "hidden"))
    {
        out = Overflow::Hidden;
        return true;
    }
    if (KwEq(tok, "clip"))
    {
        out = Overflow::Clip;
        return true;
    }
    if (KwEq(tok, "scroll"))
    {
        out = Overflow::Scroll;
        return true;
    }
    if (KwEq(tok, "auto"))
    {
        out = Overflow::Auto;
        return true;
    }
    return false;
}

void ApplyBorderShorthandTo(Border& b, const char* val)
{
    const char* p = val;
    bool any = false;
    while (*p != '\0')
    {
        while (*p != '\0' && IsSpace(*p))
        {
            ++p;
        }
        const char* tb = p;
        while (*p != '\0' && !IsSpace(*p))
        {
            ++p;
        }
        if (p == tb)
        {
            break;
        }
        char tok[32];
        u32 n = static_cast<u32>(p - tb);
        if (n >= sizeof(tok))
        {
            n = sizeof(tok) - 1;
        }
        for (u32 i = 0; i < n; ++i)
        {
            tok[i] = tb[i];
        }
        tok[n] = '\0';

        Length l;
        Color c;
        if (KwEq(tok, "none") || KwEq(tok, "hidden"))
        {
            b.style = BorderStyle::None;
            b.width = 0;
        }
        else if (ParseLength(tok, l) && l.kind == LengthKind::Px && l.value >= 0)
        {
            b.width = l.value;
            any = true;
        }
        else if (ParseColor(tok, c))
        {
            b.color = c;
            any = true;
        }
        else
        {
            b.style = BorderStyle::Solid;
            any = true;
        }
    }
    if (any && b.style == BorderStyle::None && b.width > 0)
    {
        b.style = BorderStyle::Solid;
    }
}

void ApplyBorderEdgeProp(Border& edge, const char* suffix, const char* val)
{
    if (suffix[0] == '\0')
    {
        ApplyBorderShorthandTo(edge, val);
        return;
    }
    if (StrEq(suffix, "-width"))
    {
        Length l;
        if (ParseLength(val, l) && l.kind == LengthKind::Px && l.value >= 0)
        {
            edge.width = l.value;
            if (edge.style == BorderStyle::None && l.value > 0)
            {
                edge.style = BorderStyle::Solid;
            }
        }
        return;
    }
    if (StrEq(suffix, "-color"))
    {
        Color c;
        if (ParseColor(val, c))
        {
            edge.color = c;
        }
        return;
    }
    if (StrEq(suffix, "-style"))
    {
        edge.style = (KwEq(val, "none") || KwEq(val, "hidden")) ? BorderStyle::None : BorderStyle::Solid;
        return;
    }
}

void ApplyFlexShorthand(ComputedStyle& cs, const char* val)
{
    char toks[3][64];
    u32 count = 0;
    if (!SplitTokens(val, toks, 3, count) || count == 0)
    {
        return;
    }
    if (count == 1)
    {
        if (KwEq(toks[0], "none"))
        {
            cs.flexGrow = 0;
            cs.flexShrink = 0;
            cs.flexBasis = Length::AutoVal();
            return;
        }
        if (KwEq(toks[0], "auto"))
        {
            cs.flexGrow = kFlexFactorScale;
            cs.flexShrink = kFlexFactorScale;
            cs.flexBasis = Length::AutoVal();
            return;
        }
        if (KwEq(toks[0], "initial"))
        {
            cs.flexGrow = 0;
            cs.flexShrink = kFlexFactorScale;
            cs.flexBasis = Length::AutoVal();
            return;
        }
        u32 grow = 0;
        if (ParseFlexFactor(toks[0], grow))
        {
            // CSS Flexbox §7.1.1: `flex: <number>` sets flex-shrink:1 and flex-basis:0.
            cs.flexGrow = grow;
            cs.flexShrink = kFlexFactorScale;
            cs.flexBasis = Length::Px(0);
            return;
        }
        Length basis{};
        if (ParseFlexBasisToken(toks[0], basis))
        {
            cs.flexGrow = kFlexFactorScale;
            cs.flexShrink = kFlexFactorScale;
            cs.flexBasis = basis;
            return;
        }
        return;
    }
    if (count == 2)
    {
        u32 n0 = 0;
        u32 n1 = 0;
        Length basis{};
        if (ParseFlexFactor(toks[0], n0))
        {
            if (ParseFlexFactor(toks[1], n1))
            {
                cs.flexGrow = n0;
                cs.flexShrink = n1;
                cs.flexBasis = Length::Px(0);
                return;
            }
            if (ParseFlexBasisToken(toks[1], basis))
            {
                cs.flexGrow = n0;
                cs.flexShrink = kFlexFactorScale;
                cs.flexBasis = basis;
                return;
            }
            return;
        }
        if (ParseFlexBasisToken(toks[0], basis) && ParseFlexFactor(toks[1], n1))
        {
            cs.flexGrow = n1;
            cs.flexShrink = kFlexFactorScale;
            cs.flexBasis = basis;
        }
        return;
    }
    // count == 3: <grow> <shrink> <basis> OR <basis> <grow> <shrink>.
    u32 grow = 0;
    u32 shrink = 0;
    Length basis{};
    if (ParseFlexFactor(toks[0], grow) && ParseFlexFactor(toks[1], shrink) && ParseFlexBasisToken(toks[2], basis))
    {
        cs.flexGrow = grow;
        cs.flexShrink = shrink;
        cs.flexBasis = basis;
        return;
    }
    if (ParseFlexBasisToken(toks[0], basis) && ParseFlexFactor(toks[1], grow) && ParseFlexFactor(toks[2], shrink))
    {
        cs.flexGrow = grow;
        cs.flexShrink = shrink;
        cs.flexBasis = basis;
    }
}

void ApplyGridLineShorthand(GridLine& startOut, GridLine& endOut, const char* val)
{
    if (val == nullptr)
    {
        return;
    }
    const char* slash = nullptr;
    for (const char* p = val; *p != '\0'; ++p)
    {
        if (*p == '/')
        {
            if (slash != nullptr)
            {
                return; // multiple '/' tokens -> invalid shorthand
            }
            slash = p;
        }
    }
    if (slash == nullptr)
    {
        GridLine st{};
        if (ParseGridLine(val, st))
        {
            startOut = st;
            endOut = GridLine::AutoVal();
        }
        return;
    }
    const u32 leftLen = static_cast<u32>(slash - val);
    if (leftLen == 0 || leftLen >= 64u)
    {
        return;
    }
    char leftBuf[64];
    for (u32 i = 0; i < leftLen; ++i)
    {
        leftBuf[i] = val[i];
    }
    leftBuf[leftLen] = '\0';
    GridLine st{};
    GridLine en{};
    if (ParseGridLine(leftBuf, st) && ParseGridLine(slash + 1, en))
    {
        startOut = st;
        endOut = en;
    }
}

} // namespace

void ApplyDeclaration(ComputedStyle& cs, const char* prop, const char* val)
{
    if (StrEq(prop, "display"))
    {
        if (KwEq(val, "none"))
        {
            cs.display = Display::None;
        }
        else if (KwEq(val, "inline"))
        {
            cs.display = Display::Inline;
        }
        else if (KwEq(val, "inline-block"))
        {
            cs.display = Display::InlineBlock;
        }
        else if (KwEq(val, "flex"))
        {
            cs.display = Display::Flex;
        }
        else if (KwEq(val, "inline-flex"))
        {
            cs.display = Display::InlineFlex;
        }
        else if (KwEq(val, "grid"))
        {
            cs.display = Display::Grid;
        }
        else if (KwEq(val, "inline-grid"))
        {
            cs.display = Display::InlineGrid;
        }
        else if (KwEq(val, "table"))
        {
            cs.display = Display::Table;
        }
        else if (KwEq(val, "table-row-group"))
        {
            cs.display = Display::TableRowGroup;
        }
        else if (KwEq(val, "table-header-group"))
        {
            cs.display = Display::TableHeaderGroup;
        }
        else if (KwEq(val, "table-footer-group"))
        {
            cs.display = Display::TableFooterGroup;
        }
        else if (KwEq(val, "table-row"))
        {
            cs.display = Display::TableRow;
        }
        else if (KwEq(val, "table-cell"))
        {
            cs.display = Display::TableCell;
        }
        else if (KwEq(val, "block"))
        {
            cs.display = Display::Block;
        }
        return;
    }
    if (StrEq(prop, "color"))
    {
        Color c;
        if (ParseColor(val, c))
        {
            cs.color = c;
        }
        return;
    }
    if (StrEq(prop, "background-color") || StrEq(prop, "background"))
    {
        Color c;
        if (ParseColor(val, c))
        {
            cs.backgroundColor = c;
        }
        return;
    }
    if (StrEq(prop, "font-size"))
    {
        Length l;
        if (ParseLength(val, l) && l.kind == LengthKind::Px && l.value >= 0)
        {
            cs.fontSize = l.value;
        }
        return;
    }
    if (StrEq(prop, "font-weight"))
    {
        if (StrEq(val, "bold") || StrEq(val, "bolder") || StrEq(val, "700") || StrEq(val, "800") || StrEq(val, "900"))
        {
            cs.fontWeight = FontWeight::Bold;
        }
        else if (StrEq(val, "normal") || StrEq(val, "400"))
        {
            cs.fontWeight = FontWeight::Normal;
        }
        return;
    }
    if (StrEq(prop, "font-style"))
    {
        cs.fontStyle = (StrEq(val, "italic") || StrEq(val, "oblique")) ? FontStyleKind::Italic : FontStyleKind::Normal;
        return;
    }
    if (StrEq(prop, "text-align"))
    {
        if (StrEq(val, "center"))
        {
            cs.textAlign = TextAlign::Center;
        }
        else if (StrEq(val, "right"))
        {
            cs.textAlign = TextAlign::Right;
        }
        else if (StrEq(val, "justify"))
        {
            cs.textAlign = TextAlign::Justify;
        }
        else if (StrEq(val, "left"))
        {
            cs.textAlign = TextAlign::Left;
        }
        return;
    }
    if (StrEq(prop, "text-decoration") || StrEq(prop, "text-decoration-line"))
    {
        cs.underline = StrEq(val, "underline");
        return;
    }
    if (StrEq(prop, "line-height"))
    {
        Length l;
        if (ParseLength(val, l) && l.kind == LengthKind::Px && l.value >= 0)
        {
            cs.lineHeight = l.value;
        }
        return;
    }
    if (StrEq(prop, "white-space"))
    {
        if (StrEq(val, "pre"))
        {
            cs.whiteSpace = WhiteSpace::Pre;
        }
        else if (StrEq(val, "nowrap"))
        {
            cs.whiteSpace = WhiteSpace::Nowrap;
        }
        else
        {
            cs.whiteSpace = WhiteSpace::Normal;
        }
        return;
    }
    if (StrEq(prop, "list-style") || StrEq(prop, "list-style-type"))
    {
        cs.listStyleNone = StrEq(val, "none");
        return;
    }
    if (StrEq(prop, "width"))
    {
        Length l;
        if (ParseLength(val, l) && (l.IsAuto() || l.value >= 0))
        {
            cs.width = l;
        }
        return;
    }
    if (StrEq(prop, "height"))
    {
        Length l;
        if (ParseLength(val, l) && (l.IsAuto() || l.value >= 0))
        {
            cs.height = l;
        }
        return;
    }
    if (StrEq(prop, "min-width"))
    {
        if (KwEq(val, "auto"))
        {
            cs.minWidth = Length::AutoVal();
            return;
        }
        Length l;
        if (ParseStrictNonNegLength(val, l))
        {
            cs.minWidth = l;
        }
        return;
    }
    if (StrEq(prop, "max-width"))
    {
        if (KwEq(val, "none"))
        {
            cs.maxWidth = Length::AutoVal();
            return;
        }
        Length l;
        if (ParseStrictNonNegLength(val, l))
        {
            cs.maxWidth = l;
        }
        return;
    }
    if (StrEq(prop, "min-height"))
    {
        if (KwEq(val, "auto"))
        {
            cs.minHeight = Length::AutoVal();
            return;
        }
        Length l;
        if (ParseStrictNonNegLength(val, l))
        {
            cs.minHeight = l;
        }
        return;
    }
    if (StrEq(prop, "max-height"))
    {
        if (KwEq(val, "none"))
        {
            cs.maxHeight = Length::AutoVal();
            return;
        }
        Length l;
        if (ParseStrictNonNegLength(val, l))
        {
            cs.maxHeight = l;
        }
        return;
    }
    if (StrEq(prop, "flex-direction"))
    {
        FlexDirection dir{};
        if (ParseFlexDirectionToken(val, dir))
        {
            cs.flexDirection = dir;
        }
        return;
    }
    if (StrEq(prop, "flex-wrap"))
    {
        FlexWrap wrap{};
        if (ParseFlexWrapToken(val, wrap))
        {
            cs.flexWrap = wrap;
        }
        return;
    }
    if (StrEq(prop, "flex-flow"))
    {
        char toks[2][64];
        u32 count = 0;
        if (!SplitTokens(val, toks, 2, count) || count == 0)
        {
            return;
        }
        FlexDirection dir = FlexDirection::Row;
        FlexWrap wrap = FlexWrap::Nowrap;
        bool gotDir = false;
        bool gotWrap = false;
        for (u32 i = 0; i < count; ++i)
        {
            FlexDirection d{};
            FlexWrap w{};
            if (!gotDir && ParseFlexDirectionToken(toks[i], d))
            {
                dir = d;
                gotDir = true;
            }
            else if (!gotWrap && ParseFlexWrapToken(toks[i], w))
            {
                wrap = w;
                gotWrap = true;
            }
            else
            {
                return; // invalid or duplicate token -> reject entire shorthand
            }
        }
        cs.flexDirection = dir;
        cs.flexWrap = wrap;
        return;
    }
    if (StrEq(prop, "justify-content"))
    {
        if (KwEq(val, "flex-start") || KwEq(val, "start"))
        {
            cs.justifyContent = JustifyContent::FlexStart;
        }
        else if (KwEq(val, "flex-end") || KwEq(val, "end"))
        {
            cs.justifyContent = JustifyContent::FlexEnd;
        }
        else if (KwEq(val, "center"))
        {
            cs.justifyContent = JustifyContent::Center;
        }
        else if (KwEq(val, "space-between"))
        {
            cs.justifyContent = JustifyContent::SpaceBetween;
        }
        else if (KwEq(val, "space-around"))
        {
            cs.justifyContent = JustifyContent::SpaceAround;
        }
        else if (KwEq(val, "space-evenly"))
        {
            cs.justifyContent = JustifyContent::SpaceEvenly;
        }
        return;
    }
    if (StrEq(prop, "align-items"))
    {
        if (KwEq(val, "stretch"))
        {
            cs.alignItems = AlignItems::Stretch;
        }
        else if (KwEq(val, "flex-start") || KwEq(val, "start"))
        {
            cs.alignItems = AlignItems::FlexStart;
        }
        else if (KwEq(val, "flex-end") || KwEq(val, "end"))
        {
            cs.alignItems = AlignItems::FlexEnd;
        }
        else if (KwEq(val, "center"))
        {
            cs.alignItems = AlignItems::Center;
        }
        else if (KwEq(val, "baseline"))
        {
            cs.alignItems = AlignItems::Baseline;
        }
        return;
    }
    if (StrEq(prop, "align-self"))
    {
        if (KwEq(val, "auto"))
        {
            cs.alignSelf = AlignSelf::Auto;
        }
        else if (KwEq(val, "stretch"))
        {
            cs.alignSelf = AlignSelf::Stretch;
        }
        else if (KwEq(val, "flex-start") || KwEq(val, "start"))
        {
            cs.alignSelf = AlignSelf::FlexStart;
        }
        else if (KwEq(val, "flex-end") || KwEq(val, "end"))
        {
            cs.alignSelf = AlignSelf::FlexEnd;
        }
        else if (KwEq(val, "center"))
        {
            cs.alignSelf = AlignSelf::Center;
        }
        else if (KwEq(val, "baseline"))
        {
            cs.alignSelf = AlignSelf::Baseline;
        }
        return;
    }
    if (StrEq(prop, "align-content"))
    {
        if (KwEq(val, "stretch"))
        {
            cs.alignContent = AlignContent::Stretch;
            cs.hasAlignContent = true;
        }
        else if (KwEq(val, "flex-start") || KwEq(val, "start"))
        {
            cs.alignContent = AlignContent::FlexStart;
            cs.hasAlignContent = true;
        }
        else if (KwEq(val, "flex-end") || KwEq(val, "end"))
        {
            cs.alignContent = AlignContent::FlexEnd;
            cs.hasAlignContent = true;
        }
        else if (KwEq(val, "center"))
        {
            cs.alignContent = AlignContent::Center;
            cs.hasAlignContent = true;
        }
        else if (KwEq(val, "space-between"))
        {
            cs.alignContent = AlignContent::SpaceBetween;
            cs.hasAlignContent = true;
        }
        else if (KwEq(val, "space-around"))
        {
            cs.alignContent = AlignContent::SpaceAround;
            cs.hasAlignContent = true;
        }
        return;
    }
    if (StrEq(prop, "order"))
    {
        i32 ord = 0;
        if (ParseStrictInt(val, ord))
        {
            cs.order = ord;
        }
        return;
    }
    if (StrEq(prop, "position"))
    {
        if (KwEq(val, "static"))
        {
            cs.position = Position::Static;
        }
        else if (KwEq(val, "relative"))
        {
            cs.position = Position::Relative;
        }
        else if (KwEq(val, "absolute"))
        {
            cs.position = Position::Absolute;
        }
        else if (KwEq(val, "fixed"))
        {
            cs.position = Position::Fixed;
        }
        else if (KwEq(val, "sticky"))
        {
            cs.position = Position::Sticky;
        }
        return;
    }
    if (StrEq(prop, "top"))
    {
        Length l;
        if (ParseLength(val, l))
        {
            cs.top = l;
        }
        return;
    }
    if (StrEq(prop, "right"))
    {
        Length l;
        if (ParseLength(val, l))
        {
            cs.right = l;
        }
        return;
    }
    if (StrEq(prop, "bottom"))
    {
        Length l;
        if (ParseLength(val, l))
        {
            cs.bottom = l;
        }
        return;
    }
    if (StrEq(prop, "left"))
    {
        Length l;
        if (ParseLength(val, l))
        {
            cs.left = l;
        }
        return;
    }
    if (StrEq(prop, "z-index"))
    {
        if (KwEq(val, "auto"))
        {
            cs.hasZIndex = false;
            cs.zIndex = 0;
            return;
        }
        i32 z = 0;
        if (ParseStrictInt(val, z))
        {
            cs.hasZIndex = true;
            cs.zIndex = z;
        }
        return;
    }
    if (StrEq(prop, "overflow"))
    {
        char toks[2][64];
        u32 count = 0;
        if (!SplitTokens(val, toks, 2, count) || count == 0)
        {
            return;
        }
        Overflow o0{};
        if (!ParseOverflowToken(toks[0], o0))
        {
            return;
        }
        if (count == 1)
        {
            cs.overflowX = o0;
            cs.overflowY = o0;
            return;
        }
        Overflow o1{};
        if (ParseOverflowToken(toks[1], o1))
        {
            cs.overflowX = o0;
            cs.overflowY = o1;
        }
        return;
    }
    if (StrEq(prop, "overflow-x"))
    {
        Overflow o{};
        if (ParseOverflowToken(val, o))
        {
            cs.overflowX = o;
        }
        return;
    }
    if (StrEq(prop, "overflow-y"))
    {
        Overflow o{};
        if (ParseOverflowToken(val, o))
        {
            cs.overflowY = o;
        }
        return;
    }
    if (StrEq(prop, "float"))
    {
        if (KwEq(val, "none"))
        {
            cs.floatKind = FloatKind::None;
        }
        else if (KwEq(val, "left"))
        {
            cs.floatKind = FloatKind::Left;
        }
        else if (KwEq(val, "right"))
        {
            cs.floatKind = FloatKind::Right;
        }
        return;
    }
    if (StrEq(prop, "clear"))
    {
        if (KwEq(val, "none"))
        {
            cs.clearKind = ClearKind::None;
        }
        else if (KwEq(val, "left"))
        {
            cs.clearKind = ClearKind::Left;
        }
        else if (KwEq(val, "right"))
        {
            cs.clearKind = ClearKind::Right;
        }
        else if (KwEq(val, "both"))
        {
            cs.clearKind = ClearKind::Both;
        }
        return;
    }
    if (StrEq(prop, "grid-template-columns"))
    {
        GridTrack tmp[kMaxGridTracks]{};
        u32 cnt = 0;
        if (ParseGridTrackList(val, tmp, kMaxGridTracks, cnt))
        {
            cs.gridTemplateColumns = (cnt > 0) ? val : nullptr;
        }
        return;
    }
    if (StrEq(prop, "grid-template-rows"))
    {
        GridTrack tmp[kMaxGridTracks]{};
        u32 cnt = 0;
        if (ParseGridTrackList(val, tmp, kMaxGridTracks, cnt))
        {
            cs.gridTemplateRows = (cnt > 0) ? val : nullptr;
        }
        return;
    }
    if (StrEq(prop, "grid-column-start"))
    {
        GridLine gl{};
        if (ParseGridLine(val, gl))
        {
            cs.gridColumnStart = gl;
        }
        return;
    }
    if (StrEq(prop, "grid-column-end"))
    {
        GridLine gl{};
        if (ParseGridLine(val, gl))
        {
            cs.gridColumnEnd = gl;
        }
        return;
    }
    if (StrEq(prop, "grid-row-start"))
    {
        GridLine gl{};
        if (ParseGridLine(val, gl))
        {
            cs.gridRowStart = gl;
        }
        return;
    }
    if (StrEq(prop, "grid-row-end"))
    {
        GridLine gl{};
        if (ParseGridLine(val, gl))
        {
            cs.gridRowEnd = gl;
        }
        return;
    }
    if (StrEq(prop, "grid-column"))
    {
        ApplyGridLineShorthand(cs.gridColumnStart, cs.gridColumnEnd, val);
        return;
    }
    if (StrEq(prop, "grid-row"))
    {
        ApplyGridLineShorthand(cs.gridRowStart, cs.gridRowEnd, val);
        return;
    }
    if (StrEq(prop, "flex-grow"))
    {
        u32 g = 0;
        if (ParseFlexFactor(val, g))
        {
            cs.flexGrow = g;
        }
        return;
    }
    if (StrEq(prop, "flex-shrink"))
    {
        u32 sh = 0;
        if (ParseFlexFactor(val, sh))
        {
            cs.flexShrink = sh;
        }
        return;
    }
    if (StrEq(prop, "flex-basis"))
    {
        Length b{};
        if (ParseFlexBasisToken(val, b))
        {
            cs.flexBasis = b;
        }
        return;
    }
    if (StrEq(prop, "flex"))
    {
        ApplyFlexShorthand(cs, val);
        return;
    }
    if (StrEq(prop, "row-gap") || StrEq(prop, "grid-row-gap"))
    {
        Length g{};
        if (ParseGapToken(val, g))
        {
            cs.rowGap = g;
        }
        return;
    }
    if (StrEq(prop, "column-gap") || StrEq(prop, "grid-column-gap"))
    {
        Length g{};
        if (ParseGapToken(val, g))
        {
            cs.columnGap = g;
        }
        return;
    }
    if (StrEq(prop, "gap") || StrEq(prop, "grid-gap"))
    {
        char toks[2][64];
        u32 count = 0;
        if (!SplitTokens(val, toks, 2, count) || count == 0)
        {
            return;
        }
        Length g0{};
        if (!ParseGapToken(toks[0], g0))
        {
            return;
        }
        if (count == 1)
        {
            cs.rowGap = g0;
            cs.columnGap = g0;
            return;
        }
        Length g1{};
        if (ParseGapToken(toks[1], g1))
        {
            cs.rowGap = g0;
            cs.columnGap = g1;
        }
        return;
    }

    // Margin / padding shorthands: 1-value (all), 2-value (v h),
    // 3-value (top h bottom), and 4-value (top right bottom left).
    if (StrEq(prop, "margin") || StrEq(prop, "padding"))
    {
        Length vals[4]{};
        u32 count = 0;
        const char* p = val;
        bool ok = true;
        while (*p != '\0')
        {
            while (*p != '\0' && IsSpace(*p))
            {
                ++p;
            }
            if (*p == '\0')
            {
                break;
            }
            const char* tb = p;
            while (*p != '\0' && !IsSpace(*p))
            {
                ++p;
            }
            if (count >= 4)
            {
                ok = false;
                break;
            }
            char tok[32];
            u32 n = static_cast<u32>(p - tb);
            if (n >= sizeof(tok))
            {
                n = sizeof(tok) - 1;
            }
            for (u32 i = 0; i < n; ++i)
            {
                tok[i] = tb[i];
            }
            tok[n] = '\0';
            if (!ParseLength(tok, vals[count]))
            {
                ok = false;
                break;
            }
            ++count;
        }
        if (ok && count >= 1)
        {
            EdgeLengths& edges = StrEq(prop, "margin") ? cs.margin : cs.padding;
            if (count == 1)
            {
                edges.top = edges.right = edges.bottom = edges.left = vals[0];
            }
            else if (count == 2)
            {
                edges.top = edges.bottom = vals[0];
                edges.right = edges.left = vals[1];
            }
            else if (count == 3)
            {
                edges.top = vals[0];
                edges.right = edges.left = vals[1];
                edges.bottom = vals[2];
            }
            else
            {
                edges.top = vals[0];
                edges.right = vals[1];
                edges.bottom = vals[2];
                edges.left = vals[3];
            }
        }
        return;
    }
    auto edgeSetter = [&](EdgeLengths& edges, const char* p) -> bool
    {
        Length l;
        if (StrEq(p, "-top") && ParseLength(val, l))
        {
            edges.top = l;
            return true;
        }
        if (StrEq(p, "-right") && ParseLength(val, l))
        {
            edges.right = l;
            return true;
        }
        if (StrEq(p, "-bottom") && ParseLength(val, l))
        {
            edges.bottom = l;
            return true;
        }
        if (StrEq(p, "-left") && ParseLength(val, l))
        {
            edges.left = l;
            return true;
        }
        return false;
    };
    // margin-top / padding-left / ...
    {
        const char* mtag = "margin";
        const char* ptag = "padding";
        u32 ml = 6, pl = 7;
        for (u32 i = 0;; ++i) // compare prefix "margin"
        {
            if (i == ml)
            {
                if (edgeSetter(cs.margin, prop + ml))
                {
                    return;
                }
                break;
            }
            if (prop[i] != mtag[i])
            {
                break;
            }
        }
        for (u32 i = 0;; ++i) // compare prefix "padding"
        {
            if (i == pl)
            {
                if (edgeSetter(cs.padding, prop + pl))
                {
                    return;
                }
                break;
            }
            if (prop[i] != ptag[i])
            {
                break;
            }
        }
    }

    // Border: uniform + per-edge width / color / style longhands and
    // shorthands (`border`, `border-top`, `border-right`, `border-bottom`,
    // `border-left`, and `border-{top,right,bottom,left}-{width,color,style}`).
    if (StrEq(prop, "border-width"))
    {
        char toks[4][64];
        u32 count = 0;
        if (!SplitTokens(val, toks, 4, count) || count == 0)
        {
            return;
        }
        i32 ws[4]{};
        for (u32 i = 0; i < count; ++i)
        {
            Length l;
            if (!ParseLength(toks[i], l) || l.kind != LengthKind::Px || l.value < 0)
            {
                return;
            }
            ws[i] = l.value;
        }
        i32 t = ws[0];
        i32 r = (count >= 2) ? ws[1] : ws[0];
        i32 b = (count >= 3) ? ws[2] : ws[0];
        i32 lf = (count == 4) ? ws[3] : r;
        cs.border.width = t;
        if (cs.border.style == BorderStyle::None && t > 0)
        {
            cs.border.style = BorderStyle::Solid;
        }
        auto setEdgeW = [](Border& edge, i32 w)
        {
            edge.width = w;
            if (edge.style == BorderStyle::None && w > 0)
            {
                edge.style = BorderStyle::Solid;
            }
        };
        setEdgeW(cs.borderTop, t);
        setEdgeW(cs.borderRight, r);
        setEdgeW(cs.borderBottom, b);
        setEdgeW(cs.borderLeft, lf);
        cs.hasPerEdgeBorder = true;
        return;
    }
    if (StrEq(prop, "border-color"))
    {
        Color c;
        if (ParseColor(val, c))
        {
            cs.border.color = c;
            cs.borderTop.color = c;
            cs.borderRight.color = c;
            cs.borderBottom.color = c;
            cs.borderLeft.color = c;
            cs.hasPerEdgeBorder = true;
        }
        return;
    }
    if (StrEq(prop, "border-style"))
    {
        const BorderStyle st = (KwEq(val, "none") || KwEq(val, "hidden")) ? BorderStyle::None : BorderStyle::Solid;
        cs.border.style = st;
        cs.borderTop.style = st;
        cs.borderRight.style = st;
        cs.borderBottom.style = st;
        cs.borderLeft.style = st;
        cs.hasPerEdgeBorder = true;
        return;
    }
    if (StrEq(prop, "border"))
    {
        ApplyBorderShorthandTo(cs.border, val);
        cs.borderTop = cs.border;
        cs.borderRight = cs.border;
        cs.borderBottom = cs.border;
        cs.borderLeft = cs.border;
        cs.hasPerEdgeBorder = true;
        return;
    }
    // Per-edge border properties: border-{top,right,bottom,left}[-(width|color|style)]
    {
        auto matchPrefix = [](const char* s, const char* pre, u32 preLen) -> bool
        {
            for (u32 i = 0; i < preLen; ++i)
            {
                if (s[i] != pre[i])
                {
                    return false;
                }
            }
            return true;
        };
        if (matchPrefix(prop, "border-top", 10))
        {
            ApplyBorderEdgeProp(cs.borderTop, prop + 10, val);
            cs.hasPerEdgeBorder = true;
            return;
        }
        if (matchPrefix(prop, "border-right", 12))
        {
            ApplyBorderEdgeProp(cs.borderRight, prop + 12, val);
            cs.hasPerEdgeBorder = true;
            return;
        }
        if (matchPrefix(prop, "border-bottom", 13))
        {
            ApplyBorderEdgeProp(cs.borderBottom, prop + 13, val);
            cs.hasPerEdgeBorder = true;
            return;
        }
        if (matchPrefix(prop, "border-left", 11))
        {
            ApplyBorderEdgeProp(cs.borderLeft, prop + 11, val);
            cs.hasPerEdgeBorder = true;
            return;
        }
    }
}

void ApplyDeclList(ComputedStyle& cs, const Declaration* d)
{
    for (; d != nullptr; d = d->next)
    {
        ApplyDeclaration(cs, d->property, d->value);
    }
}

void ApplyDeclListFiltered(ComputedStyle& cs, const Declaration* d, bool importantPass)
{
    for (; d != nullptr; d = d->next)
    {
        if (d->important == importantPass)
        {
            ApplyDeclaration(cs, d->property, d->value);
        }
    }
}

} // namespace duetos::web
