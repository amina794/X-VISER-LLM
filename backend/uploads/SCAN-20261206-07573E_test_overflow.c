#include <stdio.h>
#include <string.h>

void copy_name(char *input) {
    char buffer[16];
    strcpy(buffer, input);
    printf("Hello, %s\n", buffer);
}

int main(int argc, char *argv[]) {
    if (argc > 1) {
        copy_name(argv[1]);
    }
    return 0;
}
