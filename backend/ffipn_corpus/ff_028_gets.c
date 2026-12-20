#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void read_token(void) {
    char msg[8];
    gets(msg);
    printf("got: %s\n", msg);
}

int main(void) {
    (void)twice(2);
    read_token();
    return 0;
}
