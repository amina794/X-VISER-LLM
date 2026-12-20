#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

int *load_cfg(int n) {
    int *arr = (int *)malloc(32 * sizeof(int));
    arr[0] = n;
    return arr;
}

int main(void) {
    banner();
    int *r = load_cfg(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
