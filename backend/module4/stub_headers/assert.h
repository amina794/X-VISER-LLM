/* Minimal stub for -fsyntax-only verification - see stddef.h for context. */
#ifndef NDEBUG
#ifndef _STUB_ASSERT_H_ACTIVE
#define _STUB_ASSERT_H_ACTIVE
void __assert_fail(const char *expr, const char *file, unsigned line, const char *func);
#define assert(expr) ((void)((expr) || (__assert_fail(#expr, __FILE__, __LINE__, __func__), 0)))
#endif
#else
#undef assert
#define assert(expr) ((void)0)
#endif
