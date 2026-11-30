PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1

CC      ?= cc
CFLAGS  ?= -O2
WARN     = -std=c99 -Wall -Wextra -Werror -pedantic -Wshadow -Wconversion -Wno-sign-conversion
SANFLAGS = -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all

SRCS    = src/ianus.c $(wildcard src/*.h)

all: ianus

ianus: $(SRCS)
	$(CC) $(WARN) $(CFLAGS) src/ianus.c -o $@

# Unit tests under AddressSanitizer + UndefinedBehaviorSanitizer.
test: tests/test_ianus.c $(SRCS)
	$(CC) $(WARN) $(SANFLAGS) tests/test_ianus.c -o test_ianus
	./test_ianus

# Same tests without sanitizers, for toolchains that lack the runtimes.
test-nosan: tests/test_ianus.c $(SRCS)
	$(CC) $(WARN) -O2 tests/test_ianus.c -o test_ianus
	./test_ianus

# End-to-end checks of the CLI (exit codes, output formats).
e2e: ianus
	sh tests/e2e.sh ./ianus

# libFuzzer harness (needs clang with compiler-rt).
fuzz: fuzz/fuzz_ianus.c $(SRCS)
	clang -g -O1 -fsanitize=fuzzer,address,undefined fuzz/fuzz_ianus.c -o fuzz_ianus

check: test e2e

clean:
	rm -f ianus test_ianus fuzz_ianus

install: ianus
	install -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)"
	install -m 755 ianus "$(DESTDIR)$(BINDIR)/ianus"
	install -m 644 man/ianus.1 "$(DESTDIR)$(MANDIR)/ianus.1"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/ianus" "$(DESTDIR)$(MANDIR)/ianus.1"

.PHONY: all test test-nosan e2e fuzz check clean install uninstall
