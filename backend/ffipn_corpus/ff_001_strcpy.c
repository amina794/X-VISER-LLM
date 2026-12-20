#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void store_name(const char *text) {
    char buf[64];
    strcpy(buf, text);
    printf("%s\n", buf);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) store_name(argv[1]);
    return 0;
}
