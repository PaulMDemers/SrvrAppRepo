/* Sorted directory listings for the SrvrOS command line. */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MAX_DEPTH 32

static const char usage[] = "usage: tree [-a] [-d] [-L 1..32] [--] [directory]";
static int show_hidden, directories_only, status;
static int depth_limit = MAX_DEPTH;
static unsigned long directories, files;
static int branch[MAX_DEPTH];
/* Keep a single path buffer rather than allocating PATH_MAX at each level. */
static char path[PATH_MAX];

static void print_name(FILE *stream, const char *name) {
    const char *start = name;
    for (; *name; name++) {
        if ((unsigned char)*name < 32 || *name == 127) {
            fwrite(start, 1, (size_t)(name - start), stream);
            fputc('?', stream);
            start = name + 1;
        }
    }
    fputs(start, stream);
}

static void report(const char *name, int error) {
    fputs("tree: ", stderr);
    print_name(stderr, name);
    fprintf(stderr, ": %s\n", strerror(error));
    status = 1;
}

static int visible(const struct dirent *entry) {
    const char *name = entry->d_name;
    return name[0] != '.' || (show_hidden && strcmp(name, ".") && strcmp(name, ".."));
}

/* Do not follow symbolic links, including dangling links and directory loops. */
static int classify(struct dirent *entry, size_t prefix) {
    size_t length = strlen(entry->d_name);
    if (length >= sizeof(path) - prefix) {
        report(entry->d_name, ENAMETOOLONG);
        return 0;
    }
    memcpy(path + prefix, entry->d_name, length + 1);
    struct stat st;
    if (lstat(path, &st)) {
        report(path, errno);
        return 0;
    }
    entry->d_type = S_ISDIR(st.st_mode) ? DT_DIR : S_ISLNK(st.st_mode) ? DT_LNK : DT_REG;
    return !directories_only || entry->d_type == DT_DIR;
}

static void walk(int depth) {
    struct dirent **entries;
    int count = scandir(path, &entries, visible, alphasort);
    if (count < 0) {
        report(path, errno);
        return;
    }
    size_t original = strlen(path);
    size_t prefix = original;
    if (path[original - 1] != '/') {
        path[prefix++] = '/';
    }

    /* Filter before drawing branches so the last visible child closes its row. */
    int kept = 0;
    for (int i = 0; i < count; i++) {
        if (classify(entries[i], prefix)) {
            entries[kept++] = entries[i];
        } else {
            free(entries[i]);
        }
    }
    for (int i = 0; i < kept; i++) {
        struct dirent *entry = entries[i];
        branch[depth] = i + 1 < kept;
        for (int level = 0; level < depth; level++) {
            fputs(branch[level] ? "|   " : "    ", stdout);
        }
        fputs(branch[depth] ? "|-- " : "`-- ", stdout);
        print_name(stdout, entry->d_name);
        puts(entry->d_type == DT_LNK ? "@" : "");
        if (entry->d_type == DT_DIR) {
            directories++;
            if (depth + 1 < depth_limit) {
                strcpy(path + prefix, entry->d_name);  /* Bounded by classify. */
                walk(depth + 1);
            }
        } else {
            files++;
        }
        free(entry);
    }
    free(entries);
    path[original] = '\0';
}

static int parse_limit(const char *s) {
    int limit = 0;
    while (*s) {
        if (*s < '0' || *s > '9') {
            return 0;
        }
        limit = limit * 10 + (*s++ - '0');
        if (limit > MAX_DEPTH) {
            return 0;
        }
    }
    return limit;
}

int main(int argc, char **argv) {
    int index = 1;
    while (index < argc && argv[index][0] == '-') {
        const char *option = argv[index++];
        if (!strcmp(option, "--")) {
            break;
        } else if (!strcmp(option, "--version")) {
            puts("tree 1.0.0");
            return 0;
        } else if (!strcmp(option, "--help")) {
            puts(usage);
            puts("  -a  include hidden entries\n  -d  directories only\n  -L  limit listing depth");
            return 0;
        } else if (!strcmp(option, "-a")) {
            show_hidden = 1;
        } else if (!strcmp(option, "-d")) {
            directories_only = 1;
        } else if (!strcmp(option, "-L") && index < argc) {
            depth_limit = parse_limit(argv[index++]);
        } else {
            goto invalid;
        }
        if (!depth_limit) {
            goto invalid;
        }
    }
    if (argc - index > 1) {
        goto invalid;
    }
    const char *root = index == argc ? "." : argv[index];
    if (!*root || strlen(root) >= sizeof(path)) {
        report(root, *root ? ENAMETOOLONG : ENOENT);
        return 1;
    }
    strcpy(path, root);
    print_name(stdout, root);
    putchar('\n');
    walk(0);
    printf("\n%lu director%s", directories, directories == 1 ? "y" : "ies");
    if (!directories_only) {
        printf(", %lu file%s", files, files == 1 ? "" : "s");
    }
    putchar('\n');
    return status || fflush(stdout) || ferror(stdout);

invalid:
    fprintf(stderr, "%s\n", usage);
    return 2;
}
