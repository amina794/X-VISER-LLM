#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void save_path(const char *s) {
    char tmp[16];
    strcpy(tmp, s);
    printf("%s\n", tmp);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) save_path(argv[1]);
    return 0;
}
