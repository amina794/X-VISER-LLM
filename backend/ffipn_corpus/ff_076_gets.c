#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fill_record(void) {
    char cmd[8];
    gets(cmd);
    printf("got: %s\n", cmd);
}

int main(void) {
    
    fill_record();
    return 0;
}
