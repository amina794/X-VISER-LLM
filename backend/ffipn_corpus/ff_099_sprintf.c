#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void apply_cmd(const char *s, int id) {
    char data[8];
    sprintf(data, "user-%d-%s", id, s);
    puts(data);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) apply_cmd(argv[1], 7);
    return 0;
}
