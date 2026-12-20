#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void set_label(const char *user) {
    char line[32];
    strcpy(line, user);
    printf("%s\n", line);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) set_label(argv[1]);
    return 0;
}
