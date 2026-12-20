#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void save_path(const char *src, int id) {
    char buf[128];
    sprintf(buf, "user-%d-%s", id, src);
    puts(buf);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) save_path(argv[1], 7);
    return 0;
}
