#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void fill_record(const char *text) {
    char *ptr = (char *)malloc(8);
    if (!ptr) return;
    strncpy(ptr, text, 8 - 1);
    ptr[8 - 1] = 0;
    free(ptr);
    printf("%s\n", ptr);
}

int main(int argc, char **argv) {
    banner();
    if (argc > 1) fill_record(argv[1]);
    return 0;
}
