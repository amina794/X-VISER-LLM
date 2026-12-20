#ifndef _XV_UNISTD_H
#define _XV_UNISTD_H
#include <stddef.h>
typedef long ssize_t;
ssize_t read(int fd, void *b, size_t n);
ssize_t write(int fd, const void *b, size_t n);
int close(int fd);
unsigned int sleep(unsigned int s);
int getpid(void);
#endif
