from pathlib import Path
D = Path(__file__).resolve().parent / "stubs"
(D / "sys").mkdir(parents=True, exist_ok=True)
H = {}
H["stddef.h"] = """#ifndef _XV_STDDEF_H
#define _XV_STDDEF_H
typedef unsigned long size_t;
typedef long ptrdiff_t;
typedef int wchar_t;
#define NULL ((void*)0)
#define offsetof(t,m) __builtin_offsetof(t,m)
#endif
"""
H["stdarg.h"] = """#ifndef _XV_STDARG_H
#define _XV_STDARG_H
typedef __builtin_va_list va_list;
#define va_start(v,l) __builtin_va_start(v,l)
#define va_end(v) __builtin_va_end(v)
#define va_arg(v,t) __builtin_va_arg(v,t)
#define va_copy(d,s) __builtin_va_copy(d,s)
#endif
"""
H["limits.h"] = """#ifndef _XV_LIMITS_H
#define _XV_LIMITS_H
#define CHAR_BIT 8
#define SCHAR_MAX 127
#define UCHAR_MAX 255
#define CHAR_MAX 127
#define SHRT_MAX 32767
#define USHRT_MAX 65535
#define INT_MAX 2147483647
#define INT_MIN (-INT_MAX-1)
#define UINT_MAX 4294967295U
#define LONG_MAX 9223372036854775807L
#define LONG_MIN (-LONG_MAX-1L)
#define ULONG_MAX 18446744073709551615UL
#endif
"""
H["stdint.h"] = """#ifndef _XV_STDINT_H
#define _XV_STDINT_H
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long int64_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef long intptr_t;
typedef unsigned long uintptr_t;
#define SIZE_MAX 18446744073709551615UL
#define INT32_MAX 2147483647
#define UINT32_MAX 4294967295U
#endif
"""
H["stdio.h"] = """#ifndef _XV_STDIO_H
#define _XV_STDIO_H
#include <stddef.h>
#include <stdarg.h>
typedef struct _IO_FILE FILE;
extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;
#define EOF (-1)
#define BUFSIZ 8192
int printf(const char *fmt, ...);
int fprintf(FILE *f, const char *fmt, ...);
int sprintf(char *s, const char *fmt, ...);
int snprintf(char *s, size_t n, const char *fmt, ...);
int vprintf(const char *fmt, va_list ap);
int vsnprintf(char *s, size_t n, const char *fmt, va_list ap);
int scanf(const char *fmt, ...);
int sscanf(const char *s, const char *fmt, ...);
int fscanf(FILE *f, const char *fmt, ...);
int puts(const char *s);
int putchar(int c);
int fputs(const char *s, FILE *f);
int fputc(int c, FILE *f);
int putc(int c, FILE *f);
int getchar(void);
int fgetc(FILE *f);
int getc(FILE *f);
char *gets(char *s);
char *fgets(char *s, int n, FILE *f);
FILE *fopen(const char *p, const char *m);
int fclose(FILE *f);
size_t fread(void *p, size_t s, size_t n, FILE *f);
size_t fwrite(const void *p, size_t s, size_t n, FILE *f);
int fflush(FILE *f);
int feof(FILE *f);
int fseek(FILE *f, long off, int wh);
long ftell(FILE *f);
void perror(const char *s);
int remove(const char *p);
int rename(const char *a, const char *b);
#endif
"""
H["stdlib.h"] = """#ifndef _XV_STDLIB_H
#define _XV_STDLIB_H
#include <stddef.h>
#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX 2147483647
#define alloca __builtin_alloca
void *malloc(size_t n);
void *calloc(size_t n, size_t s);
void *realloc(void *p, size_t n);
void free(void *p);
int atoi(const char *s);
long atol(const char *s);
double atof(const char *s);
long strtol(const char *s, char **e, int b);
unsigned long strtoul(const char *s, char **e, int b);
int abs(int x);
long labs(long x);
int rand(void);
void srand(unsigned int s);
char *getenv(const char *n);
int system(const char *c);
void exit(int c);
void abort(void);
void qsort(void *b, size_t n, size_t s, int (*cmp)(const void *, const void *));
#endif
"""
H["string.h"] = """#ifndef _XV_STRING_H
#define _XV_STRING_H
#include <stddef.h>
void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
void *memchr(const void *s, int c, size_t n);
char *strcpy(char *d, const char *s);
char *strncpy(char *d, const char *s, size_t n);
char *strcat(char *d, const char *s);
char *strncat(char *d, const char *s, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *h, const char *n);
char *strdup(const char *s);
char *strtok(char *s, const char *d);
char *strerror(int e);
#endif
"""
H["wchar.h"] = """#ifndef _XV_WCHAR_H
#define _XV_WCHAR_H
#include <stddef.h>
wchar_t *wcscpy(wchar_t *d, const wchar_t *s);
wchar_t *wcsncpy(wchar_t *d, const wchar_t *s, size_t n);
wchar_t *wcscat(wchar_t *d, const wchar_t *s);
wchar_t *wcsncat(wchar_t *d, const wchar_t *s, size_t n);
size_t wcslen(const wchar_t *s);
int wcscmp(const wchar_t *a, const wchar_t *b);
wchar_t *wmemcpy(wchar_t *d, const wchar_t *s, size_t n);
wchar_t *wmemset(wchar_t *d, wchar_t c, size_t n);
int wprintf(const wchar_t *f, ...);
int swprintf(wchar_t *s, size_t n, const wchar_t *f, ...);
#endif
"""
H["ctype.h"] = """#ifndef _XV_CTYPE_H
#define _XV_CTYPE_H
int isalpha(int c);
int isdigit(int c);
int isalnum(int c);
int isspace(int c);
int isupper(int c);
int islower(int c);
int toupper(int c);
int tolower(int c);
#endif
"""
H["unistd.h"] = """#ifndef _XV_UNISTD_H
#define _XV_UNISTD_H
#include <stddef.h>
typedef long ssize_t;
ssize_t read(int fd, void *b, size_t n);
ssize_t write(int fd, const void *b, size_t n);
int close(int fd);
unsigned int sleep(unsigned int s);
int getpid(void);
#endif
"""
H["errno.h"] = """#ifndef _XV_ERRNO_H
#define _XV_ERRNO_H
extern int errno;
#define ENOMEM 12
#define EINVAL 22
#endif
"""
H["assert.h"] = """#ifndef _XV_ASSERT_H
#define _XV_ASSERT_H
#define assert(x) ((void)0)
#endif
"""
H["math.h"] = """#ifndef _XV_MATH_H
#define _XV_MATH_H
double sqrt(double x);
double pow(double x, double y);
double fabs(double x);
double floor(double x);
double ceil(double x);
#endif
"""
H["sys/types.h"] = """#ifndef _XV_SYS_TYPES_H
#define _XV_SYS_TYPES_H
#include <stddef.h>
typedef long ssize_t;
typedef int pid_t;
#endif
"""
for name, text in H.items():
    (D / name).write_text(text, encoding="ascii", newline="\n")
print("wrote", len(H), "stub headers to", D)