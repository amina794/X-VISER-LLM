#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void save_path(const char *s, int id) {
    char line[8];
    sprintf(line, "user-%d-%s", id, s);
    puts(line);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) save_path(argv[1], 7);
    return 0;
}
