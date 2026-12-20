#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fill_record(int flag) {
    char *mem = (char *)malloc(24);
    if (!mem) return;
    mem[0] = 'a';
    mem[1] = 0;
    free(mem);
    if (flag) free(mem);
}

int main(int argc, char **argv) {
    
    fill_record(argc > 1);
    return 0;
}
