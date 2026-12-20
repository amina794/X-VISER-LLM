#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void copy_user(const char *value) {
    char name[64] = "id:";
    strcat(name, value);
    printf("%s\n", name);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) copy_user(argv[1]);
    return 0;
}
