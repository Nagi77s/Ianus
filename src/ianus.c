/* ianus.c -- the command line.
 *
 * Parse the options, load the ignore file, walk every path, print the
 * report, and turn the result into an exit code a CI job can act on.
 * Everything else lives in the modules described in ianus.h. */

#include <stdlib.h>
#include <string.h>

#include "ianus.h"

static void usage(FILE *out) {
    fprintf(out,
            "Usage: ianus [options] [--] <path> [path ...]\n"
            "\n"
            "Scans C/C++/Objective-C sources and ELF64/Mach-O binaries for classical\n"
            "and quantum-vulnerable cryptography.\n"
            "\n"
            "Output:\n"
            "  --json               JSON report\n"
            "  --cbom               OWASP CycloneDX 1.6 CBOM\n"
            "  --sarif              SARIF 2.1.0 (GitHub code scanning)\n"
            "  -q, --quiet          Text mode: omit the summary line\n"
            "\n"
            "Scanning:\n"
            "  --include-exports    Also report crypto symbols a binary defines\n"
            "                       (default: only symbols it imports/uses)\n"
            "  --ignore-file <file> Read ignore patterns from <file> (default: .ianusignore)\n"
            "  --no-ignore          Do not read any ignore file\n"
            "\n"
            "CI:\n"
            "  --fail-on <tier>     Lowest tier that makes ianus exit 1:\n"
            "                       broken | hndl | signature (default) | never\n"
            "  --require-hybrid     Also exit 1 if a key exchange names ML-KEM alone\n"
            "                       (not a hybrid such as X25519MLKEM768)\n"
            "\n"
            "  -v, --version        Show version\n"
            "  -h, --help           Show this help\n"
            "\n"
            "Exit codes:\n"
            "  0  No finding at or above the --fail-on tier\n"
            "  1  Vulnerable cryptographic primitives found\n"
            "  2  Incomplete scan, I/O or usage error\n");
}

/* Turn the --fail-on argument into a tier. "never" becomes -1, which no
 * finding can match. Return -2 for a name we do not know. */
static int parseFailOn(const char *name) {
    if (!strcmp(name, "broken")) return RISK_BROKEN_CLASSIC;
    if (!strcmp(name, "hndl")) return RISK_HNDL_CRITICAL;
    if (!strcmp(name, "signature")) return RISK_QUANTUM_SIG;
    if (!strcmp(name, "never")) return -1;
    return -2;
}

enum { OUT_TEXT, OUT_JSON, OUT_CBOM, OUT_SARIF };

int main(int argc, char **argv) {
    int format = OUT_TEXT;
    int quiet = 0, noIgnore = 0, endOfOptions = 0, requireHybrid = 0;
    int failOn = RISK_QUANTUM_SIG;  /* By default any vulnerable finding fails. */
    const char *ignoreFile = NULL;
    ScanOptions opt = {0, NULL};

    /* Paths are collected first and scanned after all options are known,
     * so "ianus src --json" and "ianus --json src" mean the same thing. */
    const char **paths = xmalloc((size_t)argc * sizeof(*paths));
    int npaths = 0;
    int exitCode = EXIT_CLEAN;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        int hasValue = i + 1 < argc;

        /* "-" alone is a path, not an option, as in most Unix tools. */
        if (endOfOptions || arg[0] != '-' || arg[1] == '\0') {
            paths[npaths++] = arg;
        } else if (!strcmp(arg, "--")) {
            endOfOptions = 1;
        } else if (!strcmp(arg, "--json")) {
            format = OUT_JSON;
        } else if (!strcmp(arg, "--cbom")) {
            format = OUT_CBOM;
        } else if (!strcmp(arg, "--sarif")) {
            format = OUT_SARIF;
        } else if (!strcmp(arg, "-q") || !strcmp(arg, "--quiet")) {
            quiet = 1;
        } else if (!strcmp(arg, "--include-exports")) {
            opt.includeExports = 1;
        } else if (!strcmp(arg, "--require-hybrid")) {
            requireHybrid = 1;
        } else if (!strcmp(arg, "--no-ignore")) {
            noIgnore = 1;
        } else if (!strcmp(arg, "--ignore-file") && hasValue) {
            ignoreFile = argv[++i];
        } else if (!strcmp(arg, "--fail-on") && hasValue) {
            failOn = parseFailOn(argv[++i]);
            if (failOn == -2) {
                fprintf(stderr, "ianus: unknown --fail-on tier '%s' "
                                "(expected broken, hndl, signature or never)\n", argv[i]);
                exitCode = EXIT_IO_ERROR;
                goto done;
            }
        } else if (!strcmp(arg, "--ignore-file") || !strcmp(arg, "--fail-on")) {
            fprintf(stderr, "ianus: %s requires an argument\n", arg);
            exitCode = EXIT_IO_ERROR;
            goto done;
        } else if (!strcmp(arg, "-h") || !strcmp(arg, "--help")) {
            usage(stdout);
            goto done;
        } else if (!strcmp(arg, "-v") || !strcmp(arg, "--version")) {
            printf("ianus %s\n", IANUS_VERSION);
            goto done;
        } else {
            fprintf(stderr, "ianus: unknown option '%s'\n", arg);
            usage(stderr);
            exitCode = EXIT_IO_ERROR;
            goto done;
        }
    }

    if (npaths == 0) {
        usage(stderr);
        exitCode = EXIT_IO_ERROR;
        goto done;
    }

    /* The default .ianusignore may well not exist. A file the user named
     * explicitly must exist: a typo there should not silently scan the
     * vendored code they meant to exclude. */
    IgnoreList ignore;
    ignoreInit(&ignore);
    if (!noIgnore) {
        const char *file = ignoreFile ? ignoreFile : ".ianusignore";
        int rc = ignoreLoad(&ignore, file);
        if (rc < 0 || (rc > 0 && ignoreFile)) {
            fprintf(stderr, "ianus: cannot read ignore file '%s'\n", file);
            ignoreFree(&ignore);
            exitCode = EXIT_IO_ERROR;
            goto done;
        }
        if (ignore.count > 0) opt.ignore = &ignore;
    }

    /* Keep going when a path fails: one unreadable directory should not
     * hide the findings in all the others. The error still shows in the
     * exit code, and it takes precedence over findings, because a scan that
     * could not read everything cannot claim the code is clean. */
    FindingList findings;
    findingListInit(&findings);
    size_t filesScanned = 0;
    int ioError = 0;
    for (int i = 0; i < npaths; i++)
        if (walkPath(paths[i], &opt, &findings, &filesScanned) != 0) ioError = 1;

    findings.scanIncomplete = ioError;
    switch (format) {
    case OUT_CBOM:  reportCbom(stdout, &findings, filesScanned); break;
    case OUT_SARIF: reportSarif(stdout, &findings); break;
    case OUT_JSON:  reportJson(stdout, &findings, filesScanned); break;
    default:        reportText(stdout, &findings, filesScanned, quiet); break;
    }

    if (fflush(stdout) == EOF || ferror(stdout)) {
        fprintf(stderr, "ianus: could not write complete report\n");
        ioError = 1;
    }
    if (ioError)
        exitCode = EXIT_IO_ERROR;
    else if (failOn >= 0 && findingListFails(&findings, (RiskTier)failOn))
        exitCode = EXIT_FINDINGS;
    else if (requireHybrid && findingListHasStandalone(&findings))
        exitCode = EXIT_FINDINGS;

    findingListFree(&findings);
    ignoreFree(&ignore);

done:
    free(paths);
    return exitCode;
}
