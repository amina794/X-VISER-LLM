#include <stdio.h>

void readLine(void) {
    char line[32];
    gets(line);
    printf("You typed: %s\n", line);
}

int main(void) {
    readLine();
    return 0;
}
