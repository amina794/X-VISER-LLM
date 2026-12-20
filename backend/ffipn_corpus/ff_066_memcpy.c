#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void store_name(const char *text, int n) {
    char line[32];
    memcpy(line, text, n);
    printf("%c\n", line[0]);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) store_name(argv[1], (int)strlen(argv[1]));
    return 0;
}
