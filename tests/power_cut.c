/* Linked only into /cut on the disposable test ISO. Stop with the writer
 * lock held until the host kills QEMU, without running guest shutdown. */
#include <string.h>
#include <unistd.h>

int __real_renameat(int oldfd, const char *old, int newfd, const char *name);
int __real_main(int argc, char **argv);
static int after, staged;

int __wrap_main(int argc, char **argv) {
    if (argc < 2) return 2;
    after = !strcmp(argv[1], "after");
    staged = !strcmp(argv[1], "staged");
    if (!after && !staged && strcmp(argv[1], "before")) return 2;
    return __real_main(argc - 1, argv + 1);
}

static void stop(void) {
    static const char marker[] = "package power cut ready\n";
    write(1, marker, sizeof(marker) - 1);
    for (;;) sleep(1);
}

int __wrap_renameat(int oldfd, const char *old, int newfd, const char *name) {
    int commit = !strcmp(name, "active");
    if (staged && !strcmp(name, "version")) stop();
    if (commit && !after && !staged) stop();
    int result = __real_renameat(oldfd, old, newfd, name);
    if (commit && after && !result) stop();
    return result;
}
