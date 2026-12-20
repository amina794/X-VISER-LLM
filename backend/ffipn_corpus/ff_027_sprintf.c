#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void make_buf(const char *s, int id) {
    char data[32];
    sprintf(data, "user-%d-%s", id, s);
    puts(data);
}

int main(int argc, char **argv) {
    
    if (argc > 1) make_buf(argv[1], 7);
    return 0;
}
