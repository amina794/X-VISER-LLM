#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void set_label(const char *arg, int id) {
    char line[32];
    sprintf(line, "user-%d-%s", id, arg);
    puts(line);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) set_label(argv[1], 7);
    return 0;
}
