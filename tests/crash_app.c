/* Disposable test release. Ordinary 134 and SIGABRT have the same shell
 * status. Only a signal reported by wait may trigger package recovery. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--ordinary")) {
        puts("Test release returning 134");
        return 134;
    }
    if (argc == 2 && !strcmp(argv[1], "--healthy")) return 0;
    if (argc == 2 && !strcmp(argv[1], "--terminate")) return raise(SIGTERM);
    puts("Test release started");
    fflush(stdout);
    if (argc == 2 && !strcmp(argv[1], "--wait") && getchar() == EOF) return 1;
    abort();
}
