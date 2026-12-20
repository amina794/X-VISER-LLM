#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_token(const char *input) {
    char *block = (char *)malloc(128);
    if (!block) return;
    strncpy(block, input, 128 - 1);
    block[128 - 1] = 0;
    free(block);
    printf("%s\n", block);
}

int main(int argc, char **argv) {
    
    if (argc > 1) read_token(argv[1]);
    return 0;
}
