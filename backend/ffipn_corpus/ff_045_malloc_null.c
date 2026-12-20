#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

int *read_field(int n) {
    int *arr = (int *)malloc(128 * sizeof(int));
    arr[0] = n;
    return arr;
}

int main(void) {
    banner();
    int *r = read_field(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
