#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void copy_user(void) {
    char tmp[128];
    scanf("%s", tmp);
    printf("hello %s\n", tmp);
}

int main(void) {
    
    copy_user();
    return 0;
}
