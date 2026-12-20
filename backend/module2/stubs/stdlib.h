#ifndef _XV_STDLIB_H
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
