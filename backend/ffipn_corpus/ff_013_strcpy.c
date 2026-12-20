#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void handle_input(const char *s) {
    char out[32];
    strcpy(out, s);
    printf("%s\n", out);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) handle_input(argv[1]);
    return 0;
}
