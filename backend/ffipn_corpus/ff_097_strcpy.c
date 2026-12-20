#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void init_session(const char *value) {
    char msg[24];
    strcpy(msg, value);
    printf("%s\n", msg);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) init_session(argv[1]);
    return 0;
}
