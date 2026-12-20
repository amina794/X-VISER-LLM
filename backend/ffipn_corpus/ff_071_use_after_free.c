#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void apply_cmd(const char *input) {
    char *mem = (char *)malloc(8);
    if (!mem) return;
    strncpy(mem, input, 8 - 1);
    mem[8 - 1] = 0;
    free(mem);
    printf("%s\n", mem);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) apply_cmd(argv[1]);
    return 0;
}
