#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int v) { return v * 2; }

void apply_cmd(void) {
    char tmp[16];
    gets(tmp);
    printf("got: %s\n", tmp);
}

int main(void) {
    (void)twice(2);
    apply_cmd();
    return 0;
}
