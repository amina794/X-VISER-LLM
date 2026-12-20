/* Minimal stub for -fsyntax-only verification - see stddef.h for context.
 * Uses compiler builtins directly so it works even with a fully isolated
 * -nostdinc search path (no dependency on the compiler's own resource dir). */
#ifndef _STUB_STDARG_H
#define _STUB_STDARG_H

typedef __builtin_va_list va_list;
#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_arg(ap, type) __builtin_va_arg(ap, type)
#define va_end(ap) __builtin_va_end(ap)
#define va_copy(dest, src) __builtin_va_copy(dest, src)

#endif
