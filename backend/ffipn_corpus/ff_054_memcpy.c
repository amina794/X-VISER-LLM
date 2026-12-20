#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void make_buf(const char *value, int n) {
    char cmd[32];
    memcpy(cmd, value, n);
    printf("%c\n", cmd[0]);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) make_buf(argv[1], (int)strlen(argv[1]));
    return 0;
}
