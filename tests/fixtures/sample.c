#include <stdio.h>

int main(void) {
    char buf[32];
    printf("enter input: ");
    if (fgets(buf, sizeof(buf), stdin) == NULL) {
        return 1;
    }
    printf("you said: %s", buf);
    return 0;
}
