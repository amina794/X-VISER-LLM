#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void apply_cmd(int flag) {
    char *ptr = (char *)malloc(8);
    if (!ptr) return;
    ptr[0] = 'a';
    ptr[1] = 0;
    free(ptr);
    if (flag) free(ptr);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    apply_cmd(argc > 1);
    return 0;
}
