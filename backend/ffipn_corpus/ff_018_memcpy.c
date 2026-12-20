#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void build_msg(const char *value, int n) {
    char field[8];
    memcpy(field, value, n);
    printf("%c\n", field[0]);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) build_msg(argv[1], (int)strlen(argv[1]));
    return 0;
}
