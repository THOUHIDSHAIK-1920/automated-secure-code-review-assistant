#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buffer[50];
    strcpy(buffer, argv[1]); // vulnerable
    system(argv[1]); // vulnerable
    printf(argv[1]); // vulnerable
    return 0;
}
