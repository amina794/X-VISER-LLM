#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void store_name(const char *arg) {
    printf(arg);
    printf("\n");
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) store_name(argv[1]);
    return 0;
}
