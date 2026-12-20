#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void banner(void) { puts("start"); }

void fill_record(void) {
    char field[8];
    scanf("%s", field);
    printf("hello %s\n", field);
}

int main(void) {
    banner();
    fill_record();
    return 0;
}
