#include <klee/klee.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

void copy_name(char *input) {
    char buffer[16];
    klee_make_symbolic(buffer, sizeof(buffer), "buffer");
    klee_warning("VULN_LINE_REACHED");
    strcpy(buffer, input);
    printf("Hello, %s\n", buffer);
}

int __original_main_unused(int argc, char *argv[]) {
    if (argc > 1) {
        copy_name(argv[1]);
    }
    return 0;
}

int main() {
    char sym_input_0[64];
    klee_make_symbolic(sym_input_0, sizeof(sym_input_0), "sym_input_0");
    klee_assume(sym_input_0[sizeof(sym_input_0) - 1] == 0);
    copy_name(sym_input_0);
    return 0;
}
