#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

int *make_buf(int n) {
    int *block = (int *)malloc(24 * sizeof(int));
    block[0] = n;
    return block;
}

int main(void) {
    banner();
    int *r = make_buf(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
