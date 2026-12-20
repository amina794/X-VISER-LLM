#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_line(const char *s) {
    fprintf(stderr, s);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    
    if (argc > 1) process_line(argv[1]);
    return 0;
}
