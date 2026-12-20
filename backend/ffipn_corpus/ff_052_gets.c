#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void process_line(void) {
    char data[64];
    gets(data);
    printf("got: %s\n", data);
}

int main(void) {
    banner();
    process_line();
    return 0;
}
