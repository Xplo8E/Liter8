SWIFT ?= swift
HOST_PYTHON ?= python3
VENV_DIR := .venv
VENV_PYTHON := $(VENV_DIR)/bin/python3
PREFIX ?= /usr/local
DESTDIR ?=

.PHONY: all build release setup venv test test-host-files test-standalone-python test-fixtures test-full test-e2e integration check install clean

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
	$(SWIFT) test --skip KernelFixtureTests --skip KernelEndToEndTests \
		--skip ReleaseFixtureTests --skip Release22H390FixtureTests

# Standard-library file safety tests; no Swift build, firmware or device.
test-host-files:
	python3 Tests/host-file-safety-tests.py
	python3 Tests/rootfs-cleanup-tests.py

# Fast standalone Python suites needing no PyUSB, private fixtures, or prebuilt dylibs.
test-standalone-python:
	python3 Tests/hybrid-provision-tests.py
	python3 Tests/hybrid-rootfs-tests.py
	python3 Tests/l8hybrid27-tests.py
	python3 Tests/logdev-tests.py
	python3 Tests/test_hybrid_board_assets.py
	python3 Tests/test_hybrid_macho_fix.py
	python3 Tests/test_hybrid_virtualaudio_fix.py
	python3 Tests/test_hybrid_wireless_overlay.py
	python3 Tests/userspace-reboot-tests.py

test-fixtures:
	# Resolve each beta-4 and 24A435 component once per process. The tests still
	# verify exact offsets, preimages, replacements and complete output hashes.
	$(SWIFT) test -c release --filter KernelFixtureTests
	$(SWIFT) test -c release --filter ReleaseFixtureTests
	# 22H390 has its own class so each class stays small; it is the same tier.
	$(SWIFT) test -c release --filter Release22H390FixtureTests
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
integration: build test-host-files test-standalone-python venv
	PATH="$(CURDIR)/$(VENV_DIR)/bin:$$PATH" bash Tests/fw-workflow-integration.sh
	$(VENV_PYTHON) Tests/ipsw-robustness-integration.py
	$(VENV_PYTHON) Tests/firmware-container-integration.py
	$(VENV_PYTHON) Tests/python-workflow-tests.py
	# logdev oslog path resolution with a mocked sshdev: default, fallback,
	# explicit override, probe failure and timeout.
	$(VENV_PYTHON) Tests/logdev-tests.py
	# Which method type-encoding shapes the Setup patcher accepts. Assembles a
	# synthetic Mach-O per shape (ObjC __objc_methtype, iOS 18 Swift __cstring)
	# and pins that a third shape still fails rather than being patched.
	$(VENV_PYTHON) Tests/patch-setup-tests.py
	# Provisioning read-only --check and fail-closed launchd-cache guards.
	$(VENV_PYTHON) Tests/provision-guards-tests.py
	# Board scoping in `survey`: a three-device extraction tree must not report
	# one board's iBSS/iBEC as the tree's. Synthetic IM4P containers only.
	$(VENV_PYTHON) Tests/survey-board-tests.py .build/debug/liter8
	# The session guard that decides whether launchd injects. Compiles the
	# header's probe and exercises absent, legacy-empty, malformed, stale and
	# current markers. Boot-critical and otherwise uncovered by any target.
	$(VENV_PYTHON) Tests/lhook-session-tests.py
	# The AirPort credential shim: compiles the real source for the host with
	# redirected paths and checks which keychain item it claims, which it
	# leaves alone, and that it stays inert without its marker.
	$(VENV_PYTHON) Tests/l8wifi-tests.py
	# Software keychain class-key provider (L8KC + RFC 3394 compact wrap) and
	# opt-in SEP/iCloud TweakInject shims host self-tests.
	$(VENV_PYTHON) Tests/l8keychain-tests.py
	bash device/icloudfix/build-host-test.sh
	bash device/cdpfix/build-host-test.sh
	bash device/sepctkd/build-host-test.sh
	bash device/realactfix/build-host-test.sh
	# Domestic software passcode (LITER8_LOCALAUTH_TEST), coreauthd ratchet
	# state crash guard (LITER8_COREAUTH_TEST), persona fallback
	# (LITER8_PERSONA_TEST), and LaunchServices rebuild preservation
	# (LITER8_LSREBUILD_TEST) host self-tests.
	bash device/localauthfix/build.sh --host-test-only
	bash device/coreauthfix/build.sh --host-test-only
	bash device/personafix/build.sh --host-test-only
	bash device/filesfix/build.sh --host-test-only
	bash device/lsrebuildfix/build.sh --host-test-only
	bash device/usermanagerfix/build.sh --host-test-only
	$(VENV_PYTHON) Tests/boot_artifacts_sep_tests.py
	# The per-boot helper: SSH PATH links in a world-writable /tmp and the
	# lhook auto-enable opt-in, compiled for the host with redirected paths.
	$(VENV_PYTHON) Tests/l8boot-tests.py
	# The userspace reboot helper, pfwatch reboot-request watch, Preferences
	# reboot UI tweak, and provisioning wiring.
	$(VENV_PYTHON) Tests/l8reboot-tests.py
	$(VENV_PYTHON) Tests/pfwatch-reboot-watch-tests.py
	$(VENV_PYTHON) Tests/l8rebootui-tests.py
	bash Tests/l8reboot-provision-assert.sh
	# Both launchd load-command shapes: the append the reference builds use, and
	# the metadata reclaim iOS 18.7.12's 16-byte slack forces. Boot-critical and
	# otherwise uncovered; point L18_LAUNCHD at a 22H390 /sbin/launchd to repeat
	# the chain on the real binary.
	$(VENV_PYTHON) Tests/launchd-patch-tests.py
	# RootHide mode: shared dynamic jbroot discovery (l8_jbroot.h + iPhoneOS SDK
	# syntax checks), symlink normalizer / .jbroot synthesis / tweaksign / pin,
	# mocked-SSH workflow & userspace-reboot guards, PID 1 lhook blacklist /
	# RootHideConfig.plist / env self-cleanup / iPhoneOS SDK launchdhook build,
	# pure-ObjC SpringBoard+lsd hiding hooks, libroot shim, and l8roothide CLI.
	$(VENV_PYTHON) Tests/l8-jbroot-tests.py
	$(VENV_PYTHON) Tests/roothide-fixlinks-tests.py
	$(VENV_PYTHON) Tests/roothide-workflow-tests.py
	$(VENV_PYTHON) Tests/lhook-roothide-tests.py
	bash device/roothidehooks/build.sh --host-test-only
	bash device/cfprefshook/build.sh --host-test-only
	bash device/libroot/build.sh --host-test-only
	bash device/roothide/build.sh --host-test-only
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
