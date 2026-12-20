#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void read_field(void) {
    char name[32];
    gets(name);
    printf("got: %s\n", name);
}

int main(void) {
    (void)twice(2);
    read_field();
    return 0;
}
