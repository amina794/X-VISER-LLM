#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void update_title(const char *arg) {
    char buf[16] = "id:";
    strcat(buf, arg);
    printf("%s\n", buf);
}

int main(int argc, char **argv) {
    
    if (argc > 1) update_title(argv[1]);
    return 0;
}
