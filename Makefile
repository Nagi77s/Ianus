CC = clang
CFLAGS = -std=c99 -O2 -Wall -Wextra -Werror -pedantic
SANFLAGS = -g -fsanitize=address,undefined -fno-omit-frame-pointer

all: ianus

ianus: src/ianus.c
	$(CC) $(CFLAGS) src/ianus.c -o ianus

debug: src/ianus.c
	$(CC) $(CFLAGS) $(SANFLAGS) src/ianus.c -o ianus

test: tests/test_ianus.c src/ianus.c
	$(CC) $(CFLAGS) $(SANFLAGS) tests/test_ianus.c -o test_ianus
	./test_ianus

clean:
	rm -f ianus test_ianus fuzz_ianus

.PHONY: all debug test clean
