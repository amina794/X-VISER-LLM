/* Minimal stub for -fsyntax-only verification - see stddef.h for context.
 * Covers the POSIX functions most likely to appear as SAFE replacements
 * for system()/popen() in a security patch (avoiding the shell
 * entirely), plus a few other common POSIX basics. */
#ifndef _STUB_UNISTD_H
#define _STUB_UNISTD_H
#include <stddef.h>

int unlink(const char *pathname);
int rmdir(const char *pathname);
int access(const char *pathname, int mode);
int chdir(const char *path);
char *getcwd(char *buf, size_t size);

int execl(const char *path, const char *arg, ...);
int execlp(const char *file, const char *arg, ...);
int execv(const char *path, char *const argv[]);
int execvp(const char *file, char *const argv[]);
int execve(const char *path, char *const argv[], char *const envp[]);

int fork(void);
int pipe(int pipefd[2]);
int close(int fd);
long read(int fd, void *buf, size_t count);
long write(int fd, const void *buf, size_t count);
unsigned int sleep(unsigned int seconds);
int getpid(void);

#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4

#endif
