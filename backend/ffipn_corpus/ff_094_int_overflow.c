#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int *read_field(int n) {
    int *mem = (int *)malloc(n * sizeof(int));
    if (mem == NULL) return NULL;
    for (int i = 0; i < n; i++) mem[i] = i;
    return mem;
}

int main(int argc, char **argv) {
    
    int n = argc > 1 ? atoi(argv[1]) : 4;
    int *r = read_field(n);
    if (r) { printf("%d\n", r[0]); free(r); }
    return 0;
}
