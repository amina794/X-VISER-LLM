#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void update_title(const char *text, int n) {
    char out[8];
    memcpy(out, text, n);
    printf("%c\n", out[0]);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) update_title(argv[1], (int)strlen(argv[1]));
    return 0;
}
