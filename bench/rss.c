/*
 * rss - run a command and print its peak resident memory (KiB) to stderr.
 *
 * Linux keeps a process's peak RSS across execve(), so a command spawned
 * straight from a large interpreter inherits the interpreter's peak. This
 * tiny launcher forks from a small process, so the number is the tool's own.
 */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: rss command [args...]\n");
        return 2;
    }
    pid_t pid = fork();
    if (pid == 0) {
        execvp(argv[1], argv + 1);
        _exit(127);
    }
    int status = 0;
    struct rusage ru;
    if (pid < 0 || wait4(pid, &status, 0, &ru) < 0) return 2;
    fprintf(stderr, "IANUS_BENCH_MAXRSS_KIB=%ld\n", ru.ru_maxrss);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}
