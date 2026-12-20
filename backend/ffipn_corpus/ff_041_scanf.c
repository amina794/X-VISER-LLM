#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void parse_name(void) {
    char tmp[24];
    scanf("%s", tmp);
    printf("hello %s\n", tmp);
}

int main(void) {
    
    parse_name();
    return 0;
}
