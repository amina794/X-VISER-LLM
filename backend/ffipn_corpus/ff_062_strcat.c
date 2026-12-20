#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void apply_cmd(const char *user) {
    char data[32] = "id:";
    strcat(data, user);
    printf("%s\n", data);
}

int main(int argc, char **argv) {
    (void)clamp(3);
    if (argc > 1) apply_cmd(argv[1]);
    return 0;
}
