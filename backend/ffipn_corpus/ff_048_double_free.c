#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void parse_name(int flag) {
    char *arr = (char *)malloc(128);
    if (!arr) return;
    arr[0] = 'a';
    arr[1] = 0;
    free(arr);
    if (flag) free(arr);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    parse_name(argc > 1);
    return 0;
}
