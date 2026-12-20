#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void parse_name(const char *input) {
    char name[128] = "id:";
    strcat(name, input);
    printf("%s\n", name);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) parse_name(argv[1]);
    return 0;
}
