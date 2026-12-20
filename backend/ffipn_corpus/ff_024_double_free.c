#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void handle_input(int flag) {
    char *mem = (char *)malloc(8);
    if (!mem) return;
    mem[0] = 'a';
    mem[1] = 0;
    free(mem);
    if (flag) free(mem);
}

int main(int argc, char **argv) {
    
    handle_input(argc > 1);
    return 0;
}
