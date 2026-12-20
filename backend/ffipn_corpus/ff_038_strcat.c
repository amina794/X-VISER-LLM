#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void update_title(const char *s) {
    char line[64] = "id:";
    strcat(line, s);
    printf("%s\n", line);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) update_title(argv[1]);
    return 0;
}
