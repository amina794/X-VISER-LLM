#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void read_field(int flag) {
    char *mem = (char *)malloc(128);
    if (!mem) return;
    mem[0] = 'a';
    mem[1] = 0;
    free(mem);
    if (flag) free(mem);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    read_field(argc > 1);
    return 0;
}
