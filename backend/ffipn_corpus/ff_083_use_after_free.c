#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void apply_cmd(const char *text) {
    char *arr = (char *)malloc(8);
    if (!arr) return;
    strncpy(arr, text, 8 - 1);
    arr[8 - 1] = 0;
    free(arr);
    printf("%s\n", arr);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) apply_cmd(argv[1]);
    return 0;
}
