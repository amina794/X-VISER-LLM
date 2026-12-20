/* Minimal stub for -fsyntax-only verification - see stddef.h for context. */
#ifndef _STUB_STDIO_H
#define _STUB_STDIO_H
#include <stddef.h>
#include <stdarg.h>

typedef struct __FILE FILE;

extern FILE *stdin, *stdout, *stderr;

#define EOF (-1)
#define BUFSIZ 8192
#define FILENAME_MAX 260

int printf(const char *format, ...);
int fprintf(FILE *stream, const char *format, ...);
int sprintf(char *str, const char *format, ...);
int snprintf(char *str, size_t size, const char *format, ...);
int vprintf(const char *format, va_list ap);
int vfprintf(FILE *stream, const char *format, va_list ap);
int vsprintf(char *str, const char *format, va_list ap);
int vsnprintf(char *str, size_t size, const char *format, va_list ap);

int scanf(const char *format, ...);
int fscanf(FILE *stream, const char *format, ...);
int sscanf(const char *str, const char *format, ...);

char *gets(char *str);
char *fgets(char *str, int n, FILE *stream);
int fputs(const char *str, FILE *stream);
int puts(const char *s);
int putchar(int c);
int getchar(void);
int fgetc(FILE *stream);
int fputc(int c, FILE *stream);

FILE *fopen(const char *filename, const char *mode);
FILE *popen(const char *command, const char *type);
int pclose(FILE *stream);
int fclose(FILE *stream);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int fflush(FILE *stream);
long ftell(FILE *stream);
int fseek(FILE *stream, long offset, int whence);
void perror(const char *s);
int remove(const char *filename);
int rename(const char *old, const char *new_);

#endif
