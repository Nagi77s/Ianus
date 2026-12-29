/* walk.c -- decide which files to scan, read them, and hand them over.
 *
 * Given a path from the command line, walk it recursively and send every
 * interesting file to the lexer (source code) or to the binary reader
 * (executables and libraries). "Interesting" is decided cheaply, by name and
 * mode bits, before a file is opened: a large tree has many files we should
 * never read, and pruning ignored directories early saves the most time. */

#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L     /* lstat(), fileno(). */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "ianus.h"

/* Files larger than this are skipped with a warning. No hand-written C file
 * is that big, and generated blobs or firmware images would only waste time
 * and memory, since we read whole files at once. */
#define MAX_FILE_SIZE (64UL * 1024 * 1024)

/* Directory nesting limit. Real trees are far shallower; this only stops a
 * pathological tree from exhausting the stack, since we recurse. */
#define MAX_DIR_DEPTH 128

/* Extensions of C, C++ and Objective-C sources and headers. */
static int isSourceFile(const char *name) {
    static const char *exts[] = {
        ".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++",
        ".ipp", ".inl", ".tpp", ".m", ".mm", NULL
    };
    const char *dot = strrchr(name, '.');
    if (dot == NULL) return 0;
    for (int i = 0; exts[i]; i++)
        if (strcmp(dot, exts[i]) == 0) return 1;
    return 0;
}

/* Shared libraries and object files. Versioned names like libssl.so.3 have
 * the ".so" in the middle, not at the end. */
static int isLibraryFile(const char *name) {
    const char *dot = strrchr(name, '.');
    if (dot == NULL) return 0;
    if (!strcmp(dot, ".so") || !strcmp(dot, ".dylib") ||
        !strcmp(dot, ".bundle") || !strcmp(dot, ".o")) return 1;
    return strstr(name, ".so.") != NULL;
}

/* Read a whole regular file into memory. Return 0 on success (an empty file
 * gives *buf = NULL, *len = 0), -1 on error.
 *
 * We check type and size with fstat() on the file we already opened, not
 * with stat() on the path before opening it. Between a stat() and an open()
 * the file could be replaced, for example by a symlink to /dev/zero, and we
 * would read something we never checked (a "TOCTOU" race). */
static int readFile(const char *path, char **buf, size_t *len, int follow) {
    *buf = NULL;
    *len = 0;

    /* Nonblocking prevents a replaced regular file becoming a blocking FIFO.
     * Only explicitly named roots may follow a final-component symlink. */
    int fd = open(path, O_RDONLY | O_NONBLOCK | (follow ? 0 : O_NOFOLLOW));
    if (fd < 0) {
        fprintf(stderr, "ianus: cannot open '%s': %s\n", path, strerror(errno));
        return -1;
    }

    FILE *fp = fdopen(fd, "rb");
    if (!fp) { close(fd); fprintf(stderr, "ianus: fdopen failed on '%s'\n", path); return -1; }
    int rc = -1;
    struct stat st;
    if (fstat(fileno(fp), &st) != 0) {
        fprintf(stderr, "ianus: fstat failed on '%s': %s\n", path, strerror(errno));
        goto done;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "ianus: not a regular file: '%s'\n", path);
        goto done;
    }
    if (st.st_size < 0) {
        fprintf(stderr, "ianus: invalid file size on '%s'\n", path);
        goto done;
    }
    if (st.st_size == 0) {
        if (fgetc(fp) == EOF && !ferror(fp)) rc = 0;
        else fprintf(stderr, "ianus: read error or file size changed on '%s'\n", path);
        goto done;
    }
    if ((uintmax_t)st.st_size > MAX_FILE_SIZE) {
        fprintf(stderr, "ianus: skipping oversized file '%s' (> %lu MiB)\n",
                path, MAX_FILE_SIZE / (1024 * 1024));
        goto done;
    }

    size_t size = (size_t)st.st_size;
    char *data = xmalloc(size);
    size_t nread = fread(data, 1, size, fp);
    if (ferror(fp) || nread != size || fgetc(fp) != EOF || ferror(fp)) {
        fprintf(stderr, "ianus: read error or file size changed on '%s': %s\n", path, strerror(errno));
        free(data);
        goto done;
    }
    *buf = data;
    *len = nread;
    rc = 0;

done:
    fclose(fp);
    return rc;
}

/* State for walkBinary(), shared with its symbol callback. A binary lists
 * the same symbol many times (in .symtab and .dynsym, in every slice of a
 * Fat file), so we remember which (rule, import/export) pairs we already
 * reported, and report each once per file. */
typedef struct {
    const char *path;
    FindingList *out;
    int includeExports;
    unsigned char *seen;    /* 2 bytes per rule: imported, exported. */
} BinaryScan;

static void onBinarySymbol(const char *sym, size_t len, int isImport,
                           void *privdata) {
    BinaryScan *bs = privdata;

    /* Only imports by default. libcrypto.so exports every algorithm it
     * implements; listing all of them says nothing about what any program
     * uses. --include-exports is there for auditing a crypto library, or a
     * statically linked binary, where the crypto is compiled in. */
    if (!isImport && !bs->includeExports) return;

    const CryptoRule *rule = ruleFind(sym, len);
    if (rule == NULL) return;

    unsigned char *seen = &bs->seen[ruleIndex(rule) * 2 + (isImport ? 0 : 1)];
    if (*seen) return;
    *seen = 1;

    findingListAdd(bs->out, bs->path, 0, 0, rule,
                   isImport ? FINDING_BINARY_IMPORT : FINDING_BINARY_EXPORT);
}

/* Report the crypto symbols of the binary in 'buf'. */
int walkBinary(const char *path, const uint8_t *buf, size_t len,
                int includeExports, FindingList *out) {
    BinaryScan bs;
    bs.path = path;
    bs.out = out;
    bs.includeExports = includeExports;
    bs.seen = calloc(ruleCount() * 2, 1);
    if (bs.seen == NULL) {
        fprintf(stderr, "ianus: out of memory\n");
        exit(EXIT_IO_ERROR);
    }
    int complete = binScan(buf, len, onBinarySymbol, &bs);
    free(bs.seen);
    return complete;
}

/* Read one file and scan it. A file is treated as a binary if its content
 * says so, whatever its name: an executable has no extension at all.
 *
 * 'allowSource' is 0 for files we opened only because they might be
 * binaries (executables, .so files). If such a file turns out to be text,
 * like a shell script with the executable bit set, we leave it alone
 * rather than lexing it as C. */
static int scanFile(const char *path, const ScanOptions *opt, FindingList *out,
                    size_t *filesScanned, int allowSource, int follow) {
    char *buf;
    size_t len;
    int rc = readFile(path, &buf, &len, follow);
    if (rc != 0) return -1;

    if (len > 0 && binDetect((const uint8_t *)buf, len) != BIN_NONE) {
        if (!walkBinary(path, (const uint8_t *)buf, len, opt->includeExports, out)) {
            fprintf(stderr, "ianus: unsupported or incomplete binary symbol scan: '%s'\n", path);
            free(buf);
            return -1;
        }
        (*filesScanned)++;
    } else if (allowSource) {
        (*filesScanned)++;
        if (len > 0) lexScan(buf, len, path, out);
    }
    free(buf);
    return 0;
}

/* Recursive part of walkPath(). 'rootLen' is the length of the path the
 * user gave, so that ignore patterns like "src/vendor/" can be matched
 * against the path relative to it, whether the user typed "." or
 * "/home/me/project". */
static int walk(const char *path, size_t rootLen, int depth,
                const ScanOptions *opt, FindingList *out, size_t *filesScanned) {
    if (depth > MAX_DIR_DEPTH) {
        fprintf(stderr, "ianus: max directory depth (%d) exceeded at '%s'\n",
                MAX_DIR_DEPTH, path);
        return -1;
    }

    /* The path the user named is resolved with stat(), so an explicit
     * symlink is followed: they asked for it. Inside the tree we use lstat()
     * and skip symlinks, which makes symlink loops impossible. */
    struct stat st;
    if ((depth == 0 ? stat(path, &st) : lstat(path, &st)) != 0) {
        fprintf(stderr, "ianus: cannot stat '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (depth > 0 && S_ISLNK(st.st_mode)) return 0;

    /* What the user named explicitly is never ignored. */
    if (depth > 0 && opt->ignore) {
        const char *rel = path + rootLen;
        while (*rel == '/') rel++;
        if (ignoreMatch(opt->ignore, rel, S_ISDIR(st.st_mode))) return 0;
    }

    if (S_ISREG(st.st_mode)) {
        /* A file named on the command line is scanned whatever its name. */
        if (depth == 0 || isSourceFile(path))
            return scanFile(path, opt, out, filesScanned, 1, depth == 0);
        if (isLibraryFile(path) || (st.st_mode & 0111))
            return scanFile(path, opt, out, filesScanned, 0, 0);
        return 0;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (depth != 0) return 0; /* Devices, sockets, FIFOs inside tree. */
        fprintf(stderr, "ianus: unsupported explicit path '%s'\n", path);
        return -1;
    }

    DIR *dir = opendir(path);
    if (dir == NULL) {
        fprintf(stderr, "ianus: cannot open dir '%s': %s\n", path, strerror(errno));
        return -1;
    }

    /* An unreadable subdirectory should not stop the scan of the others:
     * remember the error, keep going, and report it in the exit code. */
    int failed = 0;
    size_t pathLen = strlen(path);
    int addSlash = pathLen > 0 && path[pathLen - 1] != '/';
    struct dirent *de;

    for (;;) {
        errno = 0;
        de = readdir(dir);
        if (!de) {
            if (errno) { fprintf(stderr, "ianus: readdir failed on '%s': %s\n", path, strerror(errno)); failed = 1; }
            break;
        }
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
            !strcmp(de->d_name, ".git")) continue;

        size_t childLen = pathLen + (size_t)addSlash + strlen(de->d_name) + 1;
        char *child = xmalloc(childLen);
        snprintf(child, childLen, "%s%s%s", path, addSlash ? "/" : "", de->d_name);
        if (walk(child, rootLen, depth + 1, opt, out, filesScanned) != 0) failed = 1;
        free(child);
    }
    if (closedir(dir) != 0) failed = 1;
    return failed ? -1 : 0;
}

/* Scan 'path' (a file or a directory) and append the findings to 'out'.
 * Return 0 on success, -1 if anything could not be read. */
int walkPath(const char *path, const ScanOptions *opt, FindingList *out,
             size_t *filesScanned) {
    return walk(path, strlen(path), 0, opt, out, filesScanned);
}
