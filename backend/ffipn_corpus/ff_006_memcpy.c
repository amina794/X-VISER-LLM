#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void build_msg(const char *text, int n) {
    char dest[8];
    memcpy(dest, text, n);
    printf("%c\n", dest[0]);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) build_msg(argv[1], (int)strlen(argv[1]));
    return 0;
}
