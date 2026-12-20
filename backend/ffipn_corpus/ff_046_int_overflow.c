#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

int *load_cfg(int n) {
    int *block = (int *)malloc(n * sizeof(int));
    if (block == NULL) return NULL;
    for (int i = 0; i < n; i++) block[i] = i;
    return block;
}

int main(int argc, char **argv) {
    (void)clamp(3);
    int n = argc > 1 ? atoi(argv[1]) : 4;
    int *r = load_cfg(n);
    if (r) { printf("%d\n", r[0]); free(r); }
    return 0;
}
