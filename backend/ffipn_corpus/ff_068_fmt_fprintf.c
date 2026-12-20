#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void apply_cmd(const char *text) {
    fprintf(stderr, text);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) apply_cmd(argv[1]);
    return 0;
}
