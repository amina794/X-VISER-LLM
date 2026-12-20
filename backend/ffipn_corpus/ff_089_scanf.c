#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void copy_user(void) {
    char dest[24];
    scanf("%s", dest);
    printf("hello %s\n", dest);
}

int main(void) {
    banner();
    copy_user();
    return 0;
}
