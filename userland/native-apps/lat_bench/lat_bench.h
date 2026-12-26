/*
 * DuetOS -- lat_bench: shared report format of the native and Linux twins.
 *
 * Each metric is printed as one line that tools/qemu/lat-bench.sh parses:
 *     [lat-bench] <abi> <metric>=<value> <unit>
 */
#pragma once

#define LAT_NULL_ITERS 20000UL
/* 2 MiB in total: more would trip the write-burst incident detector. */
#define LAT_COPY_ITERS 500UL
#define LAT_PING_ITERS 1000UL
#define LAT_MAP_ITERS 16UL
#define LAT_PAGE 4096UL
#define LAT_MAP_PAGES 256UL

/* Provided by each twin: write one complete line to stdout in one call. */
static void lat_emit(const char* line, unsigned long len);

static inline unsigned long lat_append(char* out, unsigned long at, const char* s)
{
    while (*s != '\0')
        out[at++] = *s++;
    return at;
}

/* One write per line, so a line is never split by another writer on COM1. */
static inline void lat_report(const char* metric, unsigned long value, const char* unit)
{
    char line[96];
    char digits[20];
    unsigned int n = 0;
    do
    {
        digits[n++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    unsigned long at = lat_append(line, 0, "[lat-bench] " LAT_ABI " ");
    at = lat_append(line, at, metric);
    line[at++] = '=';
    while (n != 0)
        line[at++] = digits[--n];
    line[at++] = ' ';
    at = lat_append(line, at, unit);
    line[at++] = '\n';
    lat_emit(line, at);
}

/* `verdict` is "done" or "FAIL (<step>)". */
static inline void lat_verdict(const char* verdict)
{
    char line[96];
    unsigned long at = lat_append(line, 0, "[lat-bench] " LAT_ABI " ");
    at = lat_append(line, at, verdict);
    line[at++] = '\n';
    lat_emit(line, at);
}
