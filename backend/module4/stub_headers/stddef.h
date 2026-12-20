/* Minimal stub for -fsyntax-only verification when no real C toolchain
 * (MSVC/MinGW) is installed. Declares just enough for typical vulnerable-
 * C patterns to type-check - not a real libc, never used for linking.
 *
 * Uses the compiler's own builtin type macros (__SIZE_TYPE__ etc.,
 * supported identically by GCC and Clang) instead of hardcoding a
 * specific type - "unsigned long" is size_t on Linux x86-64 but WRONG
 * on Windows x86-64 (LLP64: size_t is "unsigned long long" there), so
 * hardcoding one breaks on the other platform. */
#ifndef _STUB_STDDEF_H
#define _STUB_STDDEF_H

#ifndef _SIZE_T_DEFINED
#define _SIZE_T_DEFINED
typedef __SIZE_TYPE__ size_t;
#endif

#ifndef _PTRDIFF_T_DEFINED
#define _PTRDIFF_T_DEFINED
typedef __PTRDIFF_TYPE__ ptrdiff_t;
#endif

#ifndef _WCHAR_T_DEFINED
#define _WCHAR_T_DEFINED
#ifndef __cplusplus
typedef __WCHAR_TYPE__ wchar_t;
#endif
#endif

#ifndef NULL
#ifdef __cplusplus
#define NULL 0
#else
#define NULL ((void*)0)
#endif
#endif

#define offsetof(type, member) ((size_t)&(((type*)0)->member))

#endif
