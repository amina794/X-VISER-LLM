#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void process_line(void) {
    char msg[128];
    gets(msg);
    printf("got: %s\n", msg);
}

int main(void) {
    (void)clamp(3);
    process_line();
    return 0;
}
