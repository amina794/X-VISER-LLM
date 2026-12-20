#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

int *read_token(int n) {
    int *p = (int *)malloc(16 * sizeof(int));
    p[0] = n;
    return p;
}

int main(void) {
    (void)clamp(3);
    int *r = read_token(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
