#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void handle_input(const char *user) {
    char tmp[16];
    strcpy(tmp, user);
    printf("%s\n", tmp);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) handle_input(argv[1]);
    return 0;
}
