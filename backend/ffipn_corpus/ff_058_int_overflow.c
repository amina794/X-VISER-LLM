#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

int *load_entry(int n) {
    int *mem = (int *)malloc(n * sizeof(int));
    if (mem == NULL) return NULL;
    for (int i = 0; i < n; i++) mem[i] = i;
    return mem;
}

int main(int argc, char **argv) {
    (void)twice(2);
    int n = argc > 1 ? atoi(argv[1]) : 4;
    int *r = load_entry(n);
    if (r) { printf("%d\n", r[0]); free(r); }
    return 0;
}
