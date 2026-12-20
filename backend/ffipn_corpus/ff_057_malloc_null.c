#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

int *load_entry(int n) {
    int *block = (int *)malloc(128 * sizeof(int));
    block[0] = n;
    return block;
}

int main(void) {
    (void)twice(2);
    int *r = load_entry(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
