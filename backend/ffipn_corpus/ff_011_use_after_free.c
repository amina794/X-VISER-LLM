#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void read_field(const char *arg) {
    char *ptr = (char *)malloc(32);
    if (!ptr) return;
    strncpy(ptr, arg, 32 - 1);
    ptr[32 - 1] = 0;
    free(ptr);
    printf("%s\n", ptr);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) read_field(argv[1]);
    return 0;
}
