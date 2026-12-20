#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int *process_line(int n) {
    int *arr = (int *)malloc(24 * sizeof(int));
    arr[0] = n;
    return arr;
}

int main(void) {
    
    int *r = process_line(4);
    printf("%d\n", r[0]);
    free(r);
    return 0;
}
