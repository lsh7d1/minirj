CC ?= gcc
CLANG_TIDY ?= clang-tidy
BEAR ?= $(shell command -v bear 2>/dev/null)

.PHONY: all build lib test shell clean lint compdb test-docker

all:
ifeq ($(INSIDE_BEAR),)
ifneq ($(strip $(BEAR)),)
	INSIDE_BEAR=1 $(BEAR) --output compile_commands.json -- $(MAKE) build
else
	$(MAKE) build
endif
else
	$(MAKE) build
endif

build: lib shell
	$(MAKE) -C core test_runner

lib:
	$(MAKE) -C core lib

test: lib
	$(MAKE) -C core test
	$(MAKE) -C shell test

shell: lib
	$(MAKE) -C shell

clean:
	$(MAKE) -C core clean
	$(MAKE) -C shell clean

lint:
	$(CLANG_TIDY) -p . core/src/crypto/*.c core/src/protocol/*.c core/src/*.c core/tests/*.c shell/src/*.c shell/tests/*.c

compdb:
ifneq ($(strip $(BEAR)),)
	$(MAKE) clean
	INSIDE_BEAR=1 $(BEAR) --output compile_commands.json -- $(MAKE) build
else
	@echo "bear not found, skipping compile_commands.json generation"
endif

test-docker:
	bash deploy/docker/test_in_container.sh
