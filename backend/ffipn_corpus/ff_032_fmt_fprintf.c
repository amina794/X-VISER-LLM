#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void store_name(const char *value) {
    fprintf(stderr, value);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) store_name(argv[1]);
    return 0;
}
