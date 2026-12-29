# First-user pilot: inventory and regression detection

Ianus is an offline inventory tool for C-family source and supported
native symbol tables, not a compliance certificate or an exhaustive
vulnerability detector. No network service is required to run the CLI.

## Evaluate before adoption

1. Build from the reviewed source commit and run `make check`.
2. Select an authorized test repository, preferably containing known crypto
   references and negative cases. Scan with a relative path and save JSON.
3. Review findings with an engineer: mark actionable, benign/context-dependent,
   and uncertain references. Review skipped file types and ignore rules.
4. Save the JSON report and the scanner build identifier, flags, ignore file,
   target revisions, and exact paths. Check the exit status and completeness.
5. Apply a known crypto-related change and scan again with the same settings.
   Run the optional inventory comparison described in the README.

Success criteria for a pilot: the engineer can reproduce the reports,
identify at least one useful crypto reference or regression, understand false
positives and blind spots, and decide whether the workflow saves review time.
Record the actual outcome, including unsuccessful pilots.

## Next validation work (not yet demonstrated)

- Use a held-out, human-labeled corpus for real C/C++ and native binaries,
  separating data used to create rules from data used for evaluation.
- Measure precision and recall at a defined unit (e.g. operational use site),
  runtime, peak memory, supported/unsupported files, errors, and uncertainty.
- Compare tools with equivalent scope and rules; publish raw data and versions.
- Ask an independent reviewer to check labels and security claims.
- Prioritize additional formats and contextual analysis based on actual pilot
  needs, not speculative feature count.
