#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void init_session(const char *value, int id) {
    char out[32];
    sprintf(out, "user-%d-%s", id, value);
    puts(out);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) init_session(argv[1], 7);
    return 0;
}
