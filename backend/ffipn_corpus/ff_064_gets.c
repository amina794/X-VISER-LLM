#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void set_label(void) {
    char name[128];
    gets(name);
    printf("got: %s\n", name);
}

int main(void) {
    
    set_label();
    return 0;
}
