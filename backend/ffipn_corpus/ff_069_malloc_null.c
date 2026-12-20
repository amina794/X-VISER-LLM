#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

int *init_session(int n) {
    int *p = (int *)malloc(24 * sizeof(int));
    p[0] = n;
    return p;
}

int main(void) {
    banner();
    int *r = init_session(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
