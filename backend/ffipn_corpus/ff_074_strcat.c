#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void init_session(const char *input) {
    char tmp[128] = "id:";
    strcat(tmp, input);
    printf("%s\n", tmp);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) init_session(argv[1]);
    return 0;
}
