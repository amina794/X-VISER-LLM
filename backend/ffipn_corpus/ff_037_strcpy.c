#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void read_field(const char *value) {
    char tmp[24];
    strcpy(tmp, value);
    printf("%s\n", tmp);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) read_field(argv[1]);
    return 0;
}
