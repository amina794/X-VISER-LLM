#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void fill_record(const char *arg, int n) {
    char dest[64];
    memcpy(dest, arg, n);
    printf("%c\n", dest[0]);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) fill_record(argv[1], (int)strlen(argv[1]));
    return 0;
}
