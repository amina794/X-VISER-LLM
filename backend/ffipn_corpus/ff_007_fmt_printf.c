#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void handle_input(const char *input) {
    printf(input);
    printf("\n");
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) handle_input(argv[1]);
    return 0;
}
