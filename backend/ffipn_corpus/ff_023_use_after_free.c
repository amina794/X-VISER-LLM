#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void save_path(const char *user) {
    char *mem = (char *)malloc(16);
    if (!mem) return;
    strncpy(mem, user, 16 - 1);
    mem[16 - 1] = 0;
    free(mem);
    printf("%s\n", mem);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) save_path(argv[1]);
    return 0;
}
