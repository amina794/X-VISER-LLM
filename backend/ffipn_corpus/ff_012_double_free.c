#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void make_buf(int flag) {
    char *p = (char *)malloc(8);
    if (!p) return;
    p[0] = 'a';
    p[1] = 0;
    free(p);
    if (flag) free(p);
}

int main(int argc, char **argv) {
    banner();
    make_buf(argc > 1);
    return 0;
}
