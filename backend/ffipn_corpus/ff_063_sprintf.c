#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void save_path(const char *input, int id) {
    char field[24];
    sprintf(field, "user-%d-%s", id, input);
    puts(field);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) save_path(argv[1], 7);
    return 0;
}
