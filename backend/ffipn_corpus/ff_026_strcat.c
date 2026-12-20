#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void update_title(const char *arg) {
    char cmd[16] = "id:";
    strcat(cmd, arg);
    printf("%s\n", cmd);
}

int main(int argc, char **argv) {
    (void)twice(2);
    if (argc > 1) update_title(argv[1]);
    return 0;
}
