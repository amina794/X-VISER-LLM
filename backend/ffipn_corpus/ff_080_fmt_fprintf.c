#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void build_msg(const char *value) {
    fprintf(stderr, value);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) build_msg(argv[1]);
    return 0;
}
