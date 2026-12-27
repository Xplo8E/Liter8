SWIFT ?= swift
HOST_PYTHON ?= python3
VENV_DIR := .venv
VENV_PYTHON := $(VENV_DIR)/bin/python3
PREFIX ?= /usr/local
DESTDIR ?=

.PHONY: all build release setup venv test test-host-files test-fixtures test-full test-e2e integration check install clean

# Debug is the normal development build and keeps repeated CLI runs fast.
all: build

build:
	$(SWIFT) build

release:
	$(SWIFT) build -c release

setup:
	@./setup.sh
	@$(SWIFT) build --quiet
	@.build/debug/liter8 setup

# Use the same project-local environment that the Swift CLI recognizes. Keep
# its requirements marker in sync so device workflows can reuse this venv.
venv:
	@if [ ! -x "$(VENV_PYTHON)" ]; then $(HOST_PYTHON) -m venv "$(VENV_DIR)"; fi
	@expected="$$(shasum -a 256 requirements.txt | cut -d ' ' -f 1)"; \
	current="$$(cat "$(VENV_DIR)/.liter8-requirements.sha256" 2>/dev/null || true)"; \
	if [ "$$current" != "$$expected" ] || ! "$(VENV_PYTHON)" -c 'import sys, usb; assert sys.prefix != sys.base_prefix' >/dev/null 2>&1; then \
		"$(VENV_PYTHON)" -m pip install --disable-pip-version-check -r requirements.txt && \
		"$(VENV_PYTHON)" -c 'import sys, usb; assert sys.prefix != sys.base_prefix' && \
		printf '%s' "$$expected" > "$(VENV_DIR)/.liter8-requirements.sha256"; \
	fi

test:
	# Keep the normal edit/test loop responsive. Real-kernel fixture scans and
	# the deliberately duplicated production-wiring check have separate tiers.
	$(SWIFT) test --skip KernelFixtureTests --skip KernelEndToEndTests --skip ReleaseFixtureTests

# Standard-library file safety tests; no Swift build, firmware or device.
test-host-files:
	python3 Tests/host-file-safety-tests.py
	python3 Tests/rootfs-cleanup-tests.py

test-fixtures:
	# Resolve each beta-4 and 24A435 component once per process. The tests still
	# verify exact offsets, preimages, replacements and complete output hashes.
	$(SWIFT) test -c release --filter KernelFixtureTests
	$(SWIFT) test -c release --filter ReleaseFixtureTests
	python3 Tests/apply-records-fixture-tests.py

test-full:
	# Run fast tests plus the cached real-kernel fixtures. The uncached composite
	# production check is intentionally reserved for test-e2e.
	$(SWIFT) test -c release --skip KernelEndToEndTests

test-e2e:
	# Re-run the production composite resolver without the fixture cache. This is
	# expensive by design and belongs in release or resolver-change validation.
	$(SWIFT) test -c release --filter KernelEndToEndTests

# Exercise the real CLI handoff without requiring a multi-gigabyte IPSW.
integration: build test-host-files venv
	PATH="$(CURDIR)/$(VENV_DIR)/bin:$$PATH" bash Tests/fw-workflow-integration.sh
	$(VENV_PYTHON) Tests/ipsw-robustness-integration.py
	$(VENV_PYTHON) Tests/firmware-container-integration.py
	$(VENV_PYTHON) Tests/python-workflow-tests.py
	# The session guard that decides whether launchd injects. Compiles the
	# header's probe and exercises absent, legacy-empty, malformed, stale and
	# current markers. Boot-critical and otherwise uncovered by any target.
	$(VENV_PYTHON) Tests/lhook-session-tests.py
	# The AirPort credential shim: compiles the real source for the host with
	# redirected paths and checks which keychain item it claims, which it
	# leaves alone, and that it stays inert without its marker.
	$(VENV_PYTHON) Tests/l8wifi-tests.py
	# The per-boot helper: SSH PATH links in a world-writable /tmp and the
	# lhook auto-enable opt-in, compiled for the host with redirected paths.
	$(VENV_PYTHON) Tests/l8boot-tests.py
	# Scoped help and per-action option isolation. Needs no firmware: the checks
	# that want one skip unless MACHO, KERNEL and IM4P are exported.
	zsh Tests/cli_assert.sh .build/debug/liter8

check: test-full test-e2e integration

# The executable and immutable workflow resources use the layout understood by
# Liter8Resources: <prefix>/bin/liter8 and <prefix>/share/liter8/...
install: release
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/liter8/scripts" "$(DESTDIR)$(PREFIX)/share/liter8/tools" "$(DESTDIR)$(PREFIX)/share/liter8/payloads" "$(DESTDIR)$(PREFIX)/share/liter8/device"
	install -m 755 .build/release/liter8 "$(DESTDIR)$(PREFIX)/bin/liter8"
	install -m 644 requirements.txt "$(DESTDIR)$(PREFIX)/share/liter8/requirements.txt"
	install -m 644 scripts/*.py scripts/README.md "$(DESTDIR)$(PREFIX)/share/liter8/scripts/"
	if test -d tools; then cp -R tools/. "$(DESTDIR)$(PREFIX)/share/liter8/tools/"; fi
	if test -d payloads; then cp -R payloads/. "$(DESTDIR)$(PREFIX)/share/liter8/payloads/"; fi
	if test -d device; then cp -R device/. "$(DESTDIR)$(PREFIX)/share/liter8/device/"; fi

clean:
	$(SWIFT) package clean
