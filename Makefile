PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1
HEADERS := $(wildcard src/*.h)

CC = clang
CFLAGS = -std=c99 -O2 -Wall -Wextra -Werror -pedantic
SANFLAGS = -g -fsanitize=address,undefined -fno-omit-frame-pointer

all: ianus

ianus: src/ianus.c $(HEADERS)
	$(CC) $(CFLAGS) src/ianus.c -o ianus

debug: src/ianus.c $(HEADERS)
	$(CC) $(CFLAGS) $(SANFLAGS) src/ianus.c -o ianus

test: tests/test_ianus.c src/ianus.c $(HEADERS)
	$(CC) $(CFLAGS) $(SANFLAGS) tests/test_ianus.c -o test_ianus
	./test_ianus

clean:
	rm -f ianus test_ianus fuzz_ianus


install: ianus
	install -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)"
	install -m 755 ianus "$(DESTDIR)$(BINDIR)/ianus"
	install -m 644 man/ianus.1 "$(DESTDIR)$(MANDIR)/ianus.1"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/ianus" "$(DESTDIR)$(MANDIR)/ianus.1"

.PHONY: all debug test clean install uninstall
