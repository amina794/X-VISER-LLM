#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void copy_user(const char *input, int n) {
    char buf[16];
    memcpy(buf, input, n);
    printf("%c\n", buf[0]);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) copy_user(argv[1], (int)strlen(argv[1]));
    return 0;
}
