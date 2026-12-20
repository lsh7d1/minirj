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

.PHONY: openwrt
openwrt:
	@test -n "$(SDK)" && test -f "$(SDK)/include/package.mk" || { echo 'Usage: make openwrt SDK=/path/to/openwrt-sdk' >&2; exit 1; }
	@set -e; for pkg in minirj luci-app-minirj; do \
		src="$(CURDIR)/deploy/openwrt/$$pkg"; \
		[ "$$pkg" != minirj ] || src="$(CURDIR)/deploy/openwrt/package"; \
		dst="$(SDK)/package/$$pkg"; \
		[ "$$(readlink -f "$$dst")" = "$$src" ] || ln -sT "$$src" "$$dst"; \
	done
	$(MAKE) -C "$(SDK)" defconfig
	@awk '/^CONFIG_PACKAGE_(luci-app-)?minirj=[my]$$/ { n++ } END { exit n != 2 }' "$(SDK)/.config" || { echo 'Select minirj and luci-app-minirj in a little-endian SDK' >&2; exit 1; }
	$(MAKE) -C "$(SDK)" package/minirj/clean package/luci-app-minirj/clean
	$(MAKE) -C "$(SDK)" package/minirj/compile
	$(MAKE) -C "$(SDK)" package/luci-app-minirj/compile
	@set -e; arch=$$(awk -F'"' '/^CONFIG_TARGET_ARCH_PACKAGES=/ {print $$2}' "$(SDK)/.config"); \
		base="$(SDK)/bin/packages/$$arch/base"; out="dist/$$arch"; mkdir -p "$$out"; \
		if grep -qx 'CONFIG_USE_APK=y' "$(SDK)/.config"; then \
			cp "$$base"/minirj-[0-9]*.apk "$$base"/luci-app-minirj-[0-9]*.apk "$$out/"; \
		else \
			cp "$$base"/minirj_*_"$$arch".ipk "$$base"/luci-app-minirj_*_all.ipk "$$out/"; \
		fi
