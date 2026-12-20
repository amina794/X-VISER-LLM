#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void load_entry(void) {
    char dest[16];
    scanf("%s", dest);
    printf("hello %s\n", dest);
}

int main(void) {
    banner();
    load_entry();
    return 0;
}
