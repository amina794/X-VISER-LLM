#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void copy_user(const char *s) {
    char dest[8] = "id:";
    strcat(dest, s);
    printf("%s\n", dest);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) copy_user(argv[1]);
    return 0;
}
