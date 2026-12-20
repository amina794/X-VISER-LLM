#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void load_cfg(const char *arg) {
    fprintf(stderr, arg);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) load_cfg(argv[1]);
    return 0;
}
