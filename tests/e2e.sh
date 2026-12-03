#!/bin/sh
# End-to-end CLI checks: exit codes and output formats.
set -u
BIN=${1:-./ianus}
fail=0

expect() {  # expect <exit-code> <description> -- <command...>
    want=$1; desc=$2; shift 3
    "$@" >/tmp/ianus_e2e.out 2>/tmp/ianus_e2e.err
    got=$?
    if [ "$got" -eq "$want" ]; then
        echo "  PASS $desc"
    else
        echo "  FAIL $desc (exit $got, expected $want)"; fail=1
    fi
}

contains() {  # contains <pattern> <description>
    if grep -q -- "$1" /tmp/ianus_e2e.out; then
        echo "  PASS $2"
    else
        echo "  FAIL $2 (missing: $1)"; fail=1
    fi
}

echo "Running ianus end-to-end tests..."
expect 0 "--version"                    -- "$BIN" --version
expect 2 "no arguments is a usage error" -- "$BIN"
expect 2 "unknown option"               -- "$BIN" --bogus examples
expect 2 "missing path"                 -- "$BIN" /nonexistent/path
expect 2 "bad --fail-on value"          -- "$BIN" --fail-on maybe examples

expect 1 "demo has findings"            -- "$BIN" examples/demo.c
contains "demo.c:11:5: MD5_Init"        "text output has file:line:col"
contains "3 finding(s)"                 "summary line"

expect 1 "OpenSSL 3 key IDs"            -- "$BIN" examples/openssl3_migration.c
contains "EVP_PKEY_RSA"                 "EVP_PKEY_RSA detected"
contains "X25519MLKEM768"               "hybrid group inventoried"

expect 1 "C++ file"                     -- "$BIN" examples/modern.cpp
contains "modern.cpp:11:5: crypto_sign_detached" "line tracking through raw string"

expect 0 "--fail-on broken skips signature-only file" -- "$BIN" --fail-on broken examples/modern.cpp
expect 0 "--fail-on never"              -- "$BIN" --fail-on never examples
expect 1 "directory scan"               -- "$BIN" -q examples

expect 1 "--json"                       -- "$BIN" --json examples/demo.c
contains '"kind": "source"'             "JSON kind field"
expect 1 "--cbom"                       -- "$BIN" --cbom examples/demo.c
contains '"specVersion": "1.6"'         "CBOM spec version"
expect 1 "--sarif"                      -- "$BIN" --sarif examples/demo.c
contains '"ruleId": "IANUS002"'         "SARIF rule id"

expect 0 "pq_forms has only PQC-READY findings" -- "$BIN" examples/pq_forms.c
contains "\[hybrid\]"                   "hybrid form shown"
contains "\[standalone\]"               "standalone form shown"
contains "\[draft\]"                    "draft form shown"
contains "agility (heuristic): 1 of 5"  "agility line counts lookups"
expect 1 "--require-hybrid fails on ML-KEM alone" -- "$BIN" --require-hybrid examples/pq_forms.c
expect 0 "--require-hybrid ignores a pure hybrid file" -- "$BIN" --require-hybrid examples/hybrid_only.c
expect 1 "--json carries pq_form and agility" -- "$BIN" --json --fail-on never --require-hybrid examples/pq_forms.c
contains '"pq_form": "standalone"'      "JSON pq_form"
contains '"agility": { "fixed": 4, "selectable": 1 }' "JSON agility"

if [ "$fail" -ne 0 ]; then echo "E2E FAILED"; exit 1; fi
echo "All end-to-end tests passed."
