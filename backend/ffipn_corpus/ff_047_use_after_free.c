#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void make_buf(const char *text) {
    char *mem = (char *)malloc(16);
    if (!mem) return;
    strncpy(mem, text, 16 - 1);
    mem[16 - 1] = 0;
    free(mem);
    printf("%s\n", mem);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) make_buf(argv[1]);
    return 0;
}
