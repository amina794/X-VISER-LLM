/* Minimal stub for -fsyntax-only verification - see stddef.h for context.
   Covers just what this project's own code uses (srand(time(NULL)) in
   module5/fuzz_checker.py's generated harness) - not a full time.h. */
#ifndef _STUB_TIME_H
#define _STUB_TIME_H
#include <stddef.h>

typedef long time_t;

time_t time(time_t *tloc);
double difftime(time_t end, time_t beginning);
size_t strftime(char *str, size_t count, const char *format, const void *tp);

#endif
