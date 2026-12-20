#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_field(int flag) {
    char *ptr = (char *)malloc(64);
    if (!ptr) return;
    ptr[0] = 'a';
    ptr[1] = 0;
    free(ptr);
    if (flag) free(ptr);
}

int main(int argc, char **argv) {
    
    read_field(argc > 1);
    return 0;
}
