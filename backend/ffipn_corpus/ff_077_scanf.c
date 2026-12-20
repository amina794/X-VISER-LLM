#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void load_entry(void) {
    char buf[64];
    scanf("%s", buf);
    printf("hello %s\n", buf);
}

int main(void) {
    banner();
    load_entry();
    return 0;
}
