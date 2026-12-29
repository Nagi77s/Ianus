PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1

CC      ?= cc
CFLAGS  ?= -O2
WARN     = -std=c99 -Wall -Wextra -Werror -pedantic -Wshadow -Wconversion -Wno-sign-conversion
SANFLAGS = -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all

# The program is the modules plus main(). Tests and the fuzzer link the
# same modules with their own main(), so what they test is what ships.
MODULES = src/util.c src/rules.c src/lexer.c src/binary.c src/ignore.c \
          src/report.c src/walk.c
HEADERS = src/ianus.h

all: ianus

ianus: src/ianus.c $(MODULES) $(HEADERS)
	$(CC) $(WARN) $(CFLAGS) src/ianus.c $(MODULES) -o $@

# Unit tests under AddressSanitizer + UndefinedBehaviorSanitizer.
test: tests/test_ianus.c $(MODULES) $(HEADERS)
	$(CC) $(WARN) $(SANFLAGS) tests/test_ianus.c $(MODULES) -o test_ianus
	./test_ianus

# Same tests without sanitizers, for toolchains that lack the runtimes.
test-nosan: tests/test_ianus.c $(MODULES) $(HEADERS)
	$(CC) $(WARN) -O2 tests/test_ianus.c $(MODULES) -o test_ianus
	./test_ianus

# End-to-end checks of the CLI (exit codes, output formats).
e2e: ianus
	sh tests/e2e.sh ./ianus

# libFuzzer harness (needs clang with compiler-rt).
fuzz: fuzz/fuzz_ianus.c $(MODULES) $(HEADERS)
	clang -g -O1 -fsanitize=fuzzer,address,undefined fuzz/fuzz_ianus.c $(MODULES) -o fuzz_ianus

# Labeled reference files: precision and recall, plus grep on the same files.
corpus: ianus
	python3 tests/corpus/run.py ./ianus

diff-test:
	python3 tests/test_diff.py

check: test e2e corpus diff-test bench-check

clean:
	rm -f ianus test_ianus fuzz_ianus

install: ianus
	install -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)"
	install -m 755 ianus "$(DESTDIR)$(BINDIR)/ianus"
	install -m 644 man/ianus.1 "$(DESTDIR)$(MANDIR)/ianus.1"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/ianus" "$(DESTDIR)$(MANDIR)/ianus.1"

.PHONY: all test test-nosan e2e corpus fuzz check clean install uninstall

# Benchmark figures in the docs must match bench/results.json (no projects needed).
bench-check:
	python3 bench/check_docs.py

.PHONY: bench-check
