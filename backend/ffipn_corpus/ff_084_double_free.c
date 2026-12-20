#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void load_cfg(int flag) {
    char *ptr = (char *)malloc(24);
    if (!ptr) return;
    ptr[0] = 'a';
    ptr[1] = 0;
    free(ptr);
    if (flag) free(ptr);
}

int main(int argc, char **argv) {
    (void)twice(2);
    load_cfg(argc > 1);
    return 0;
}
