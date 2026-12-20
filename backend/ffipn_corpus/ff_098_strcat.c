#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void copy_user(const char *s) {
    char data[128] = "id:";
    strcat(data, s);
    printf("%s\n", data);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) copy_user(argv[1]);
    return 0;
}
