#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

int *apply_cmd(int n) {
    int *mem = (int *)malloc(64 * sizeof(int));
    mem[0] = n;
    return mem;
}

int main(void) {
    banner();
    int *r = apply_cmd(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
