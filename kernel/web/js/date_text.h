#pragma once

#include "util/types.h"

/*
 * DuetOS -- kernel/web/js: the text forms of a Date (ECMA-262 21.4.4.35 to
 * 21.4.4.43) and the parser for the ones that are not ISO 8601. Pure text and
 * calendar fields; the time value itself is handled in builtins.cpp.
 *
 * GAP: one time zone (UTC) and one locale (en-US) -- revisit when the engine
 * gets a time-zone table.
 */

namespace duetos::web::js
{

// Calendar fields of a time value, in UTC.
struct CivilTime
{
    i64 year;    // full year, e.g. 1970
    i64 month;   // 0..11 (0 = January)
    i64 day;     // 1..31
    i64 weekday; // 0..6 (0 = Sunday)
    i64 hour;    // 0..23
    i64 minute;  // 0..59
    i64 second;  // 0..59
    i64 millis;  // 0..999
};

enum class DateText : u8
{
    Full,       // Fri Mar 07 2025 15:04:05 GMT+0000 (Coordinated Universal Time)
    DateOnly,   // Fri Mar 07 2025
    TimeOnly,   // 15:04:05 GMT+0000 (Coordinated Universal Time)
    Utc,        // Fri, 07 Mar 2025 15:04:05 GMT
    LocaleDate, // 3/7/2025
    LocaleTime, // 3:04:05 PM
    Locale,     // 3/7/2025, 3:04:05 PM
};

// Longest text FormatDateText writes (the year has at most 6 digits and a sign).
inline constexpr u32 kDateTextMax = 80;
// Writes the text without a NUL and returns its length.
u32 FormatDateText(DateText form, const CivilTime& t, char (&out)[kDateTextMax]);

// What ParseDateWords read. The fields are in range but not checked against
// the calendar ("Feb 30" is left to the caller's arithmetic).
struct WordDate
{
    i64 year;
    i64 month; // 0..11
    i64 day;   // 1..31
    i64 hour;
    i64 minute;
    i64 second;
    i64 millis;
    i64 offsetMinutes; // east of UTC; 0 when the text names no zone
};

// The forms above with a month name, in any order of day, month and year
// ("March 7, 2025", "7 Mar 2025 10:00", "Fri, 07 Mar 2025 15:04:05 GMT",
// "Mar 7 2025 3:04 PM +0100") and "3/7/2025". Weekday names and text in
// parentheses are skipped. Returns false for anything else. Linear in `len`.
bool ParseDateWords(const char* s, u32 len, WordDate& out);

} // namespace duetos::web::js
