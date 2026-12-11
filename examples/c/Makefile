# KEMVYRA C example.
#
# Build the FFI library first:
#   cargo build --release -p kemvyra-ffi
#
# Then:
#   make            # builds ./kemvyra-example
#   make run        # builds and runs
#   make clean

CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -I../../crates/kemvyra-ffi/include
LIBDIR ?= ../../target/release
UNAME := $(shell uname -s 2>/dev/null)

ifeq ($(OS),Windows_NT)
  LDLIBS := -L$(LIBDIR) -lkemvyra_ffi
  RUNPATH := PATH="$(LIBDIR);$$PATH"
else ifeq ($(UNAME),Darwin)
  LDLIBS := -L$(LIBDIR) -lkemvyra_ffi
  RUNPATH := DYLD_LIBRARY_PATH="$(LIBDIR):$$DYLD_LIBRARY_PATH"
else
  LDLIBS := -L$(LIBDIR) -lkemvyra_ffi -Wl,-rpath,$(abspath $(LIBDIR))
  RUNPATH :=
endif

.PHONY: all run clean

all: kemvyra-example

kemvyra-example: example.c
	$(CC) $(CFLAGS) example.c -o $@ $(LDLIBS)

run: kemvyra-example
	$(RUNPATH) ./kemvyra-example

clean:
	rm -f kemvyra-example kemvyra-example.exe
