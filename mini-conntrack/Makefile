CC      := gcc
CBASE   := -std=c11 -Wall -Wextra -Werror -D_GNU_SOURCE -Isrc
CREL    := $(CBASE) -O2
CDBG    := $(CBASE) -O1 -g -fsanitize=address,undefined

ifeq ($(MAKECMDGOALS),debug)
  CF     := $(CDBG)
  LDBG   := -fsanitize=address,undefined
else ifeq ($(MAKECMDGOALS),test)
  CF     := $(CDBG)
  LDBG   := -fsanitize=address,undefined
else
  CF     := $(CREL)
  LDBG   :=
endif

LIB_SRCS  := $(filter-out src/main.c, $(wildcard src/*.c))
LIB_OBJS  := $(LIB_SRCS:.c=.o)
TARGET    := mini-conntrack
TEST_SRCS := $(wildcard tests/*.c)
TEST_BINS := $(TEST_SRCS:.c=)

.PHONY: all debug test clean

all: $(TARGET)

debug: clean $(TARGET)

$(TARGET): $(LIB_OBJS) src/main.c
	$(CC) $(CF) $(LDBG) -o $@ $^

src/%.o: src/%.c
	$(CC) $(CF) -c -o $@ $<

test: $(TEST_BINS)
	@for t in $(TEST_BINS); do \
		printf "=== %s ===\n" "$$t"; \
		$$t || exit 1; \
	done
	@echo "All tests passed."

tests/%: tests/%.c $(LIB_OBJS)
	$(CC) $(CF) $(LDBG) -o $@ $^

clean:
	rm -f src/*.o $(TARGET) $(TEST_BINS)
