#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void fill_record(const char *text) {
    char data[32];
    strcpy(data, text);
    printf("%s\n", data);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) fill_record(argv[1]);
    return 0;
}
