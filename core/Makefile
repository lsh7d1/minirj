CC ?= gcc
AR ?= ar
CLANG_TIDY ?= clang-tidy
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -pedantic -O2 -I$(CURDIR)/include
EXTRA_CFLAGS ?=

SRCS = src/crypto/md5.c \
       src/crypto/md5_vz.c \
       src/crypto/des.c \
       src/crypto/ripemd128.c \
       src/crypto/whirlpool_tables.c \
       src/crypto/whirlpool.c \
       src/crypto/rc4.c \
       src/crypto/v3.c \
       src/protocol/eapol.c \
       src/protocol/hello.c \
       src/protocol/tlv.c \
       src/state_machine.c

OBJS = $(SRCS:.c=.o)
LIB = libc_minirj_core.a

TEST_SRCS = tests/test_main.c \
            tests/test_crypto.c \
            tests/test_protocol.c \
            tests/test_state_machine.c

TEST_OBJS = $(TEST_SRCS:.c=.o)
TEST_BIN = test_runner

.PHONY: all lib test clean lint

all: lib test

lib: $(LIB)

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

%.o: %.c
	$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -c $< -o $@

$(TEST_BIN): $(TEST_OBJS) $(LIB)
	$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $(TEST_OBJS) $(LIB)

test: $(TEST_BIN)
	./$(TEST_BIN)

lint:
	$(CLANG_TIDY) -p .. $(SRCS) $(TEST_SRCS)

clean:
	rm -f $(OBJS) $(TEST_OBJS) $(LIB) $(TEST_BIN)
