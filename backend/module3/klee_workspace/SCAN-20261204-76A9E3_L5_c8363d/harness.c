char *gets(char *s);
#include <klee/klee.h>
#include <stdlib.h>
#include <stdio.h>

void readLine(void) {
    char line[32];
    klee_make_symbolic(line, sizeof(line), "line");
    klee_warning("VULN_LINE_REACHED");
    gets(line);
    printf("You typed: %s\n", line);
}

int __original_main_unused(void) {
    readLine();
    return 0;
}

int main() {

    readLine();
    return 0;
}
