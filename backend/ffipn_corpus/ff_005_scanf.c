#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_token(void) {
    char line[64];
    scanf("%s", line);
    printf("hello %s\n", line);
}

int main(void) {
    
    read_token();
    return 0;
}
