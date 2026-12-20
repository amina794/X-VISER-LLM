#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void set_label(const char *input) {
    printf(input);
    printf("\n");
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) set_label(argv[1]);
    return 0;
}
