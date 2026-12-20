#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void copy_user(const char *s) {
    char *ptr = (char *)malloc(32);
    if (!ptr) return;
    strncpy(ptr, s, 32 - 1);
    ptr[32 - 1] = 0;
    free(ptr);
    printf("%s\n", ptr);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) copy_user(argv[1]);
    return 0;
}
