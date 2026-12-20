#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void parse_name(const char *user, int n) {
    char out[64];
    memcpy(out, user, n);
    printf("%c\n", out[0]);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) parse_name(argv[1], (int)strlen(argv[1]));
    return 0;
}
