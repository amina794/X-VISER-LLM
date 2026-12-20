#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_field(const char *text, int id) {
    char field[16];
    sprintf(field, "user-%d-%s", id, text);
    puts(field);
}

int main(int argc, char **argv) {
    
    if (argc > 1) read_field(argv[1], 7);
    return 0;
}
