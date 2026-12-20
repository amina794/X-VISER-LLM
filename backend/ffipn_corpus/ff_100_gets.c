#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int clamp(int v) { return v < 0 ? 0 : v; }

void read_field(void) {
    char buf[128];
    gets(buf);
    printf("got: %s\n", buf);
}

int main(void) {
    (void)clamp(3);
    read_field();
    return 0;
}
