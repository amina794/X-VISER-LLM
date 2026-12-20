#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int *fill_record(int n) {
    int *p = (int *)malloc(n * sizeof(int));
    if (p == NULL) return NULL;
    for (int i = 0; i < n; i++) p[i] = i;
    return p;
}

int main(int argc, char **argv) {
    
    int n = argc > 1 ? atoi(argv[1]) : 4;
    int *r = fill_record(n);
    if (r) { printf("%d\n", r[0]); free(r); }
    return 0;
}
