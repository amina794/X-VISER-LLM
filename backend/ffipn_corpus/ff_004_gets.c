#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void save_path(void) {
    char cmd[16];
    gets(cmd);
    printf("got: %s\n", cmd);
}

int main(void) {
    
    save_path();
    return 0;
}
