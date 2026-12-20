CC ?= gcc
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -pedantic -O2 -D_GNU_SOURCE -I$(CURDIR)/include -I$(CURDIR)/../core/include
EXTRA_CFLAGS ?=
LDFLAGS ?=
EXTRA_LDFLAGS ?=

SRCS = src/net.c \
       src/netlink.c \
       src/dhcp.c \
       src/supervise.c \
       src/health.c \
       src/config.c \
       src/main.c

OBJS = $(SRCS:.c=.o)
CORE_LIB = ../core/libc_minirj_core.a
BIN = minirj

TEST_BPF_BIN = tests/test_bpf
TEST_MOCK_SERVER_BIN = tests/mock_server

.PHONY: all test clean

all: $(BIN) $(TEST_BPF_BIN) $(TEST_MOCK_SERVER_BIN)

$(CORE_LIB):
	$(MAKE) -C ../core lib

%.o: %.c
	$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -c $< -o $@

$(BIN): $(OBJS) $(CORE_LIB)
	$(CC) $(CFLAGS) $(EXTRA_CFLAGS) $(LDFLAGS) $(EXTRA_LDFLAGS) -o $@ $(OBJS) $(CORE_LIB)

$(TEST_BPF_BIN): tests/test_bpf.c
	$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $<

$(TEST_MOCK_SERVER_BIN): tests/mock_server.c $(CORE_LIB)
	$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $< $(CORE_LIB)

test: $(BIN) $(TEST_BPF_BIN) $(TEST_MOCK_SERVER_BIN)
	@if [ "$$(id -u)" = "0" ]; then \
		./$(TEST_BPF_BIN) && \
		bash tests/run_e2e_test.sh; \
	else \
		unshare -r -n sh -c "./$(TEST_BPF_BIN)" && \
		unshare -r -n bash tests/run_e2e_test.sh; \
	fi

clean:
	rm -f $(OBJS) $(BIN) $(TEST_BPF_BIN) $(TEST_MOCK_SERVER_BIN)
