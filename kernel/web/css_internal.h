#pragma once

/*
 * DuetOS — CSS engine internal interface (not part of the public API).
 *
 * Declares the declaration-application entry point shared between the
 * cascade driver (css.cpp) and the property-setter table (css_apply.cpp).
 * Split out so the large flat `value -> ComputedStyle field` dispatch
 * lives in its own translation unit instead of bloating the cascade
 * file. Nothing outside the CSS engine includes this.
 */

#include "web/css.h"

namespace duetos::web
{

/// Parse a non-negative strict CSS length/percentage token ("0", "12px",
/// "50%", "1.5em", "2rem") into `out`. Rejects negatives, `auto`, trailing
/// garbage, and non-zero unitless numbers. Defined in css_values.cpp.
bool ParseStrictNonNegLength(const char* s, Length& out);

/// Parse a strict signed CSS `<integer>` (e.g. "-5", "0", "+10", "42"),
/// saturating to [-1000000, 1000000]. Rejects units, decimals, and trailing
/// garbage. Defined in css_values.cpp.
bool ParseStrictInt(const char* s, i32& out);

/// Apply one `property: value` pair onto `cs`. Unknown / unparseable
/// properties are silently ignored. Defined in css_apply.cpp.
void ApplyDeclaration(ComputedStyle& cs, const char* prop, const char* val);

/// Apply a whole declaration list (in order; later wins) onto `cs`.
/// A CSS-wide keyword value (`inherit` / `initial` / `unset`) copies the
/// property's field(s) from `parent` (nullptr == the initial style, i.e. the
/// root element) or from the initial style instead of being parsed.
void ApplyDeclList(ComputedStyle& cs, const Declaration* d, const ComputedStyle* parent = nullptr);

/// Apply only normal (`importantPass == false`) or `!important`
/// (`importantPass == true`) declarations from `d` onto `cs`.
void ApplyDeclListFiltered(ComputedStyle& cs, const Declaration* d, bool importantPass,
                           const ComputedStyle* parent = nullptr);

} // namespace duetos::web
