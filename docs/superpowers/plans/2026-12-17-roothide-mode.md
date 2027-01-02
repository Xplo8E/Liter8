# RootHide Jailbreak Mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an explicit, opt-in RootHide jailbreak mode (`--jb-mode roothide`) to Liter8 across Swift CLI/Core, shared C runtime discovery, PID 1 `lhook` app blacklisting, System helpers, TweakInject shims, Python orchestration, device provisioning/finalization scripts, tests, and documentation while maintaining 100% zero regression on default rootless (`/var/jb`) mode.

**Architecture:** Dynamic runtime discovery of `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>` (validated by upstream `libroothide`'s 64-bit XOR checksum) via a shared pure-C header `device/common/l8_jbroot.h`, paired with host/dpkg symlink normalization (`device/roothide_fixlinks.py`, `device/tweaksign/roothide-fixlinks.sh`) so `@loader_path/.jbroot` works on stock `dyld` without kernel R/W `dyldhook`, and a pure-C XML/`bplist00` `CFBundleIdentifier` blacklist in PID 1 `lhook`.

**Tech Stack:** Swift 6 (ArgumentParser, Swift Testing), C99 / Objective-C (macOS clang + iPhoneOS SDK universal `arm64 + arm64e`), Python 3 (stdlib `unittest`, `tarfile`, `pathlib`), POSIX `/bin/sh` & `bash`/`zsh`.

**Spec:** `docs/superpowers/specs/2026-12-17-roothide-mode-design.md`

## Global Constraints

- **Default mode unchanged:** `--jb-mode` defaults strictly to `rootless`; when omitted, 100% of existing `/var/jb` paths, `bootstrap_1900.tar.zst`, `device/ellekit.pin`, `/tmp/bin` links, `/Applications/Sileo.app`, and existing tests stay identical.
- **CLI scoping & env scrubbing:** `--jb-mode <rootless|roothide>` is accepted ONLY on `fw bootstrap`, `fw provision`, `fw finalize`, `fw setup-shell`, `fw setup-debugger`, `fw userspace-reboot` and rejected on all other subcommands. `FirmwareScriptRunner.swift` MUST scrub any inherited `LITER8_JB_MODE` env var before setting it explicitly from the CLI flag.
- **`jbrand` format & XOR checksum:** Directory basename MUST be exact 24 bytes: `".jbroot-"` (8) + 16 **uppercase** ASCII hex `[0-9A-F]`; 64-bit `val != 0` and `(uint8_t)(val & 0xFF) == (uint8_t)(((val>>8)^(val>>16)^(val>>24)^(val>>32)^(val>>40)^(val>>48)^(val>>56)) & 0xFF)`.
- **Fail-closed mixed-mode & symlink guards:** RootHide mode MUST NEVER create `/var/jb`, `/private/var/jb`, `/Applications/Sileo.app`, or `/tmp/bin` symlinks. Coexistence of `/var/jb` and `.jbroot-*`, multiple `.jbroot-*` directories, or symlinked `.jbroot-*` MUST fail closed.
- **No CoreFoundation/Foundation in PID 1 `lhook` or `l8acmuc`:** `device/common/l8_jbroot.h` and `device/launchdhook/lhook_blacklist.h` MUST be pure C99/POSIX.
- **Pinned upstream RootHide SHA-256 digests (never fabricate):**
  - `Procursus-roothide 1900`: `https://roothide.github.io/procursus/bootstraps/1900/bootstrap.tar.zst` (`20760617` B, SHA-256 `73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6`)
  - `ellekit 1.2-3`: `https://roothide.github.io/debfiles/ellekit_1.2-3_iphoneos-arm64e.deb` (`127496` B, SHA-256 `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3`)
  - `Sileo 2.5.1-14`: `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/sileo.deb` (`3794664` B, SHA-256 `ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636`)
  - `libkrw0-dummy`: `https://raw.githubusercontent.com/roothide/Bootstrap/main/libkrw0-dummy.deb` (`844` B, SHA-256 `2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4`)
- **Zero hardware-verification claims:** Never execute device-mutating commands; label all on-device RootHide execution **hardware-unverified** in docs and reports.

## Review Focus

1. **Symlinked or spoofed `.jbroot-<16HEX>` directory:** A symlink at `/private/var/containers/Bundle/Application/.jbroot-<16HEX>` pointing outside `Application/` must be rejected by `l8_jbroot_discover()` (`lstat` + `S_ISDIR`), `device_userspace_reboot.py`, and `install_bootstrap.sh` / `sshrd_provision.sh` — pinned in Tasks 2, 4, and 8.
2. **Mixed-mode state (`/var/jb` AND `.jbroot-<16HEX>` both present, or two `.jbroot-*` dirs):** Must fail closed (`errno = EEXIST`) in `l8_jbroot_discover()`, `l8reboot`, `device_userspace_reboot.py`, `install_bootstrap.sh`, and `sshrd_provision.sh` — pinned in Tasks 2, 4, 6, and 8.
3. **Truncated or malformed `bplist00` / XML `Info.plist` inside an app bundle:** Must return `-1` without out-of-bounds reads or crashes in PID 1 `lhook_read_bundle_id()` — pinned in Task 5.
4. **Symlink traversal (`..` escaping `<jbroot>`) in `roothide_fixlinks.py`:** Must fail closed rather than rewriting a symlink to escape `<jbroot>` — pinned in Task 3.
5. **Inherited `LITER8_JB_MODE=roothide` in parent shell when CLI omits `--jb-mode`:** Must be scrubbed to `rootless` by `FirmwareScriptRunner.swift` so rootless invocations are never silently promoted to roothide — pinned in Task 1.

---

## Parallel Wave Schedule

- **Wave 1 (Parallel, disjoint files):** Tasks 1, 2, 3, 4
- **Wave 2 (Parallel, disjoint files; depends on Task 2):** Tasks 5, 6, 7
- **Wave 3 (Parallel, disjoint files; depends on Waves 1 & 2):** Tasks 8, 9

---

### Task 1: Swift `JailbreakMode` Core + CLI `--jb-mode` & Env Scrubbing (Wave 1)

**Files:**
- Create: `Sources/Liter8Core/Firmware/JailbreakMode.swift`
- Modify: `Sources/Liter8CLI/FirmwareCommands.swift`
- Modify: `Sources/Liter8CLI/FirmwareWorkflowRunner.swift`
- Modify: `Sources/Liter8CLI/FirmwareScriptRunner.swift`
- Create: `Tests/Liter8CoreTests/Firmware/JailbreakModeTests.swift`
- Modify: `Tests/cli_assert.sh`
- Modify: `Tests/fw-workflow-integration.sh`

**Interfaces:**
- Consumes: Existing `FirmwareWorkflowRunner`, `FirmwareScriptRunner`, `FirmwareCommands` ArgumentParser tree.
- Produces:
  - `public enum JailbreakMode: String, Sendable, Equatable, CaseIterable { case rootless, roothide }`
  - `public enum JBRand { public static func checksum(_ value: UInt64) -> UInt8; public static func isValid(_ value: UInt64) -> Bool; public static func isValidDirectoryName(_ name: String) -> Bool; public static func generate() -> UInt64; public static func directoryName(for value: UInt64) -> String }`
  - CLI `--jb-mode <rootless|roothide>` on `Bootstrap`, `Provision`, `Finalize`, `SetupShell`, `SetupDebugger`, `UserspaceReboot`.
  - Scrubbed `LITER8_JB_MODE` env var forwarded to `device_provision.py` and `device_userspace_reboot.py`.

- [ ] **Step 1: Write failing Swift unit tests in `Tests/Liter8CoreTests/Firmware/JailbreakModeTests.swift`**
  Test `JailbreakMode(rawValue:)` (`rootless`, `roothide`, invalid), `JBRand.checksum`, `JBRand.isValid(0) == false`, `JBRand.generate()` produces valid non-zero checksummed values, `JBRand.isValidDirectoryName` accepts `.jbroot-<16-UPPERCASE-HEX>` with valid checksum and rejects lowercase hex, wrong length, bad checksum, `.jbroot-0000000000000000`, and path traversal (`../.jbroot-...`).
- [ ] **Step 2: Run `swift test --filter JailbreakModeTests` to verify RED**
  Expected: FAIL (`cannot find 'JailbreakMode' in scope`).
- [ ] **Step 3: Implement `Sources/Liter8Core/Firmware/JailbreakMode.swift`**
  Implement `JailbreakMode` and `JBRand` using `SystemRandomNumberGenerator` for `generate()`, matching the exact XOR checksum in Global Constraints.
- [ ] **Step 4: Wire `--jb-mode` and `LITER8_JB_MODE` scrubbing in `FirmwareCommands.swift`, `FirmwareWorkflowRunner.swift`, `FirmwareScriptRunner.swift`**
  - Add `extension JailbreakMode: ExpressibleByArgument {}` in `FirmwareCommands.swift`.
  - Add `@Option(name: .customLong("jb-mode"), ...)` (default `.rootless`) ONLY to `Bootstrap`, `Provision`, `Finalize`, `SetupShell`, `SetupDebugger`, `UserspaceReboot`.
  - Pass `jbMode: JailbreakMode = .rootless` through `FirmwareWorkflowRunner.runPreparedAction` and `FirmwareScriptRunner.run`.
  - In `FirmwareScriptRunner.swift`, unconditionally `environment.removeValue(forKey: "LITER8_JB_MODE")`, then set `environment["LITER8_JB_MODE"] = jbMode.rawValue` for those 6 actions only.
- [ ] **Step 5: Add CLI scoping & env-scrubbing tests in `Tests/cli_assert.sh` and `Tests/fw-workflow-integration.sh`**
  - In `Tests/cli_assert.sh`: verify `--jb-mode` appears in `--help` for `bootstrap`, `provision`, `finalize`, `setup-shell`, `setup-debugger`, `userspace-reboot` AND is rejected on `boot`, `get-boot`, `prepare`, `make-cfw`, `restore-cfw`.
  - In `Tests/fw-workflow-integration.sh`: verify `LITER8_JB_MODE=roothide` in parent env is scrubbed to `rootless` when `--jb-mode` is omitted, and forwarded as `roothide` when `--jb-mode roothide` is passed.
- [ ] **Step 6: Verify GREEN**
  Run `swift test --filter JailbreakModeTests`, `swift build`, `zsh Tests/cli_assert.sh .build/debug/liter8`, and `bash Tests/fw-workflow-integration.sh` (redirecting logs, checking exit codes).
- [ ] **Step 7: Commit**
  `git commit -m "feat(cli): add opt-in --jb-mode roothide with LITER8_JB_MODE scrubbing"`

---

### Task 2: Shared C Runtime Discovery Header `device/common/l8_jbroot.h` + Host Unit Tests (Wave 1)

**Files:**
- Create: `device/common/l8_jbroot.h`
- Create: `Tests/l8-jbroot-tests.py`

**Interfaces:**
- Consumes: Standard POSIX / Darwin headers (`<stdint.h>`, `<stddef.h>`, `<string.h>`, `<errno.h>`, `<sys/stat.h>`, `<dirent.h>`, `<dlfcn.h>`, `<limits.h>`).
- Produces: `device/common/l8_jbroot.h` exposing:
  - `L8_JBROOT_PREFIX`, `L8_JBROOT_PREFIX_LEN`, `L8_JBROOT_HEX_LEN`, `L8_JBROOT_NAME_LEN`, `L8_JBROOT_PATH_MAX`, `L8_JBROOT_ENV_ROOT` (`"__LHOOK_ROOT"`)
  - Overridable `L8_JBROOT_VAR_JB_PATH` (default `"/private/var/jb"`), `L8_JBROOT_APPS_DIR` (default `"/private/var/containers/Bundle/Application"`), `L8_JBROOT_SKIP_UID_CHECK`
  - `l8_jbrand_checksum(uint64_t)`
  - `l8_jbrand_is_valid(uint64_t)`
  - `l8_jbroot_is_valid_name(const char *name, uint64_t *out_jbrand)`
  - `l8_jbroot_is_valid_path(const char *path, int *out_is_roothide)`
  - `l8_jbroot_discover(char *out_buf, size_t out_size, int *out_is_roothide)`
  - `l8_jbroot_from_dso(const void *addr_in_image, char *out_buf, size_t out_size, int *out_is_roothide)`
  - `l8_jbroot_join(char *out_buf, size_t out_size, const char *jbroot, const char *rel_path)`

- [ ] **Step 1: Write failing host test suite `Tests/l8-jbroot-tests.py`**
  Compiles a C test harness with `clang -Wall -Wextra -Werror` and a real shared `.dylib` placed inside a temp `<root>/.jbroot-<16HEX>/usr/lib/TweakInject/test.dylib` (and `<root>/var/jb/usr/lib/TweakInject/test.dylib`) to exercise:
  - `l8_jbrand_checksum` / `l8_jbrand_is_valid` (zero, valid, bad checksum)
  - `l8_jbroot_is_valid_name` (valid uppercase, lowercase rejected, wrong len, bad prefix, bad checksum)
  - `l8_jbroot_discover`: neither (`ENOENT`), rootless only (`is_roothide=0`), roothide only (`is_roothide=1`), mixed rootless+roothide (`EEXIST` fail-closed), two valid `.jbroot-*` (`EEXIST` fail-closed), symlinked `.jbroot-*` rejected, invalid-checksum `.jbroot-*` ignored, 36-char UUID app dirs ignored
  - `l8_jbroot_from_dso`: real `dlopen` of a temp dylib in `.jbroot-<16HEX>/usr/lib/TweakInject/` and `/var/jb/usr/lib/TweakInject/`
  - `l8_jbroot_join`: normal join, leading slash, `..` traversal rejected (`EINVAL`), buffer overflow (`ENAMETOOLONG`)
  - Also cross-compile syntax check against `xcrun --sdk iphoneos clang -arch arm64 -arch arm64e -fsyntax-only` if SDK is present.
- [ ] **Step 2: Run `python3 Tests/l8-jbroot-tests.py` to verify RED**
  Expected: FAIL (`device/common/l8_jbroot.h: file not found`).
- [ ] **Step 3: Implement `device/common/l8_jbroot.h`**
  Pure C99, zero warnings under `-Wall -Wextra -Werror`.
- [ ] **Step 4: Run `python3 Tests/l8-jbroot-tests.py` to verify GREEN**
  Expected: PASS (all test cases + iPhoneOS SDK syntax check passing).
- [ ] **Step 5: Commit**
  `git commit -m "feat(device): add shared l8_jbroot.h runtime discovery header and host tests"`

---

### Task 3: Symlink Normalizer, `.jbroot` Link Synthesizer, `tweaksign.sh`, & `ellekit-roothide.pin` (Wave 1)

**Files:**
- Create: `device/roothide_fixlinks.py`
- Create: `device/tweaksign/roothide-fixlinks.sh`
- Modify: `device/tweaksign/tweaksign.sh`
- Create: `device/ellekit-roothide.pin`
- Create: `Tests/roothide-fixlinks-tests.py`

**Interfaces:**
- Consumes: Upstream verified SHA-256 digests from Global Constraints.
- Produces:
  - `device/roothide_fixlinks.py <jbroot_dir> [--check] [--allow-staging-name]`
  - `device/tweaksign/roothide-fixlinks.sh` (POSIX `/bin/sh` dpkg post-invoke hook)
  - Updated `device/tweaksign/tweaksign.sh` (resolves `JBROOT` from `$0`; in roothide mode also re-signs `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, `Library/PreferenceBundles`; in `/var/jb` mode keeps exact rootless behavior!)
  - `device/ellekit-roothide.pin` (pinning `ellekit_1.2-3_iphoneos-arm64e.deb` `741d3ffd...`)

- [ ] **Step 1: Write failing tests in `Tests/roothide-fixlinks-tests.py`**
  Tests:
  - `roothide_fixlinks.py` converts internal absolute symlinks (e.g. `usr/lib/TweakLoader.dylib -> /usr/lib/ellekit/libinjector.dylib`) to relative symlinks (`ellekit/libinjector.dylib`) and resolves them cleanly without dangling.
  - Synthesizes `.jbroot -> .` at root and relative `.jbroot -> ../../.jbroot`, `../../../.jbroot` in every directory containing a Mach-O file (synthetic 4-byte Mach-O magic `FEEDFACF` / `CAFEBABE`), including `usr/lib/ellekit/` and `Library/PreferenceBundles/Foo.bundle/`.
  - Rejects symlinks attempting `..` traversal escaping `<jbroot>` (fail closed, exit non-zero).
  - Rejects invalid `.jbroot-*` directory name unless `--allow-staging-name` is passed.
  - `--check` fails before fixing and passes after fixing; idempotent on repeat runs.
  - `roothide-fixlinks.sh` runs under `/bin/sh` against a temp `.jbroot-<16HEX>` tree and passes `roothide_fixlinks.py --check`.
  - `tweaksign.sh` preserves `/var/jb` rootless mode and derives `<jbroot>` dynamically when invoked from `<jbroot>/usr/libexec/liter8/tweaksign` (verified with stub `ldid`/`codesign` in `PATH` checking `TweakInject`, `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, and `Library/PreferenceBundles`).
  - `device/ellekit-roothide.pin` parses cleanly in bash and carries exact pinned SHA-256 `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3`.
- [ ] **Step 2: Run `python3 Tests/roothide-fixlinks-tests.py` to verify RED**
- [ ] **Step 3: Implement `device/roothide_fixlinks.py`, `device/tweaksign/roothide-fixlinks.sh`, `device/tweaksign/tweaksign.sh`, and `device/ellekit-roothide.pin`**
- [ ] **Step 4: Run `python3 Tests/roothide-fixlinks-tests.py` to verify GREEN**
- [ ] **Step 5: Commit**
  `git commit -m "feat(device): add roothide symlink fixer, dynamic tweaksign, and ellekit-roothide pin"`

---

### Task 4: Python Host Orchestration (`device_provision.py`, `device_userspace_reboot.py`) + Tests (Wave 1)

**Files:**
- Modify: `scripts/device_provision.py`
- Modify: `scripts/device_userspace_reboot.py`
- Create: `Tests/roothide-workflow-tests.py`

**Interfaces:**
- Consumes: `LITER8_JB_MODE` env var (`"rootless"` default or `"roothide"`), pinned `ROOTHIDE_BOOTSTRAP_SHA256 = "73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6"`.
- Produces:
  - `scripts/device_provision.py`: validates `LITER8_JB_MODE` (fails closed on unknown values), checks `BOOTSTRAP_SHA256` for `rootless` or `ROOTHIDE_BOOTSTRAP_SHA256` (when present) for `roothide`, forwards `LITER8_JB_MODE` to device scripts.
  - `scripts/device_userspace_reboot.py`: `resolve_roothide_jbroot(...)` SSH probe enforcing `/var/jb` absent and unique valid XOR-checksummed non-symlink root-owned `.jbroot-<16HEX>`, verifying `<jbroot>/usr/bin/l8reboot` and `<jbroot>/.lhook_autoenable` in roothide mode while keeping rootless mode 100% unchanged.

- [ ] **Step 1: Write failing tests in `Tests/roothide-workflow-tests.py`**
  - `device_provision.py`:
    - Rejects invalid `LITER8_JB_MODE=bogus` (fail closed).
    - Rootless mode still requires `device/bootstrap_1900.tar.zst` matching `BOOTSTRAP_SHA256`.
    - RootHide mode verifies `device/bootstrap_roothide_1900.tar.zst` against `ROOTHIDE_BOOTSTRAP_SHA256` (rejecting corrupted hash, allowing deferred download when absent during `bootstrap`/`fetch_payloads`) and forwards `LITER8_JB_MODE=roothide`.
  - `device_userspace_reboot.py` (with FakeDevice SSH mock):
    - Rootless mode keeps exact `/var/jb/usr/bin/l8reboot` and `/var/jb/.lhook_autoenable` probes.
    - RootHide mode discovers unique valid `.jbroot-<16HEX>` and checks `<jbroot>/usr/bin/l8reboot` + `<jbroot>/.lhook_autoenable`.
    - RootHide mode FAILS CLOSED when `/var/jb` exists (mixed mode), when 0 `.jbroot-*` exist, when 2 `.jbroot-*` exist, when `.jbroot-*` fails XOR checksum, or when `.jbroot-*` is a symlink!
- [ ] **Step 2: Run `python3 Tests/roothide-workflow-tests.py` to verify RED**
- [ ] **Step 3: Update `scripts/device_provision.py` and `scripts/device_userspace_reboot.py`**
- [ ] **Step 4: Run `python3 Tests/roothide-workflow-tests.py`, `python3 Tests/userspace-reboot-tests.py`, and `python3 Tests/python-workflow-tests.py` to verify GREEN (zero regression!)**
- [ ] **Step 5: Commit**
  `git commit -m "feat(scripts): support LITER8_JB_MODE=roothide in provisioning and userspace reboot"`

---

### Task 5: PID 1 `lhook`, Pure-C App Blacklist, `lhookctl`, `systemhook_icon`, `sbextissue` (Wave 2)

**Files:**
- Create: `device/launchdhook/lhook_blacklist.h`
- Modify: `device/launchdhook/lhook_session.h`
- Modify: `device/launchdhook/lhook.c`
- Modify: `device/launchdhook/lhookctl.c`
- Modify: `device/launchdhook/systemhook_icon.c`
- Modify: `device/launchdhook/sbextissue.c`
- Modify: `device/launchdhook/build.sh`
- Create: `Tests/lhook-roothide-tests.py`

**Interfaces:**
- Consumes: `device/common/l8_jbroot.h` (from Task 2).
- Produces:
  - `device/launchdhook/lhook_blacklist.h`: pure-C `lhook_extract_app_bundle`, `lhook_read_bundle_id` (XML + `bplist00`), `lhook_is_blacklisted` (mtime-cached `<jbroot>/etc/roothide.blacklist`, root-owned, `!S_IWGRP && !S_IWOTH`, max 64KB).
  - `device/launchdhook/lhook_session.h`: `lhook_session_enabled_at(path)` + `lhook_session_write_at(path)` + existing `lhook_session_enabled()`.
  - `device/launchdhook/lhook.c`: dynamic `<jbroot>` discovery, Seatbelt grants on `<jbroot>`, `roothide.blacklist` enforcement, full env stripping (`DYLD_INSERT_LIBRARIES`, `LITER8_SANDBOX_*`, `__LHOOK_ROOT`, `_SafeMode`, `_MSSafeMode`) on denied/blacklisted spawns, transient `__LHOOK_ROOT` self-cleanup in `lhook_init()`.
  - `device/launchdhook/lhookctl.c`: dual-mode `enable`/`disable`/`status` + `blacklist <list|add|remove|check> [entry]`.
  - `device/launchdhook/systemhook_icon.c` & `sbextissue.c`: dynamic `<jbroot>`.

- [ ] **Step 1: Write failing host + iOS SDK test suite `Tests/lhook-roothide-tests.py`**
  - Pure-C host tests for `lhook_blacklist.h`:
    - `lhook_extract_app_bundle`: 36-char UUID app path, `.app/PlugIns/Ext.appex/Ext`, rejects 24-char `.jbroot-<16HEX>` path, rejects non-UUID paths.
    - `lhook_read_bundle_id`: real XML plist, real binary `bplist00` (generated via Python `plistlib.FMT_BINARY`!), UTF-16BE string value, missing key, truncated/corrupted `bplist00` (must return `-1`, no crash), oversized file (>256KB) rejected.
    - `lhook_is_blacklisted`: matches by `CFBundleIdentifier`, by `Foo.app` basename, by exact `/path/to/bin`; ignores comments/blank lines; rejects group/world-writable blacklist file; non-blacklisted apps return `0`.
  - Host tests for `lhookctl` compiled against temp `.jbroot-<16HEX>`: `status`, `enable`, `disable`, `blacklist add`, duplicate `add`, `list`, `check` (exit 0/1), `remove`, rejects newline/control-char injection.
  - Host tests for `lhook_session_enabled_at` / `lhook_session_write_at`.
  - Real iPhoneOS SDK cross-compile check running `device/launchdhook/build.sh` (into a temp output dir so git tree stays clean!) verifying universal `arm64 + arm64e`, `flags=0x2`, zero entitlements, and `__interpose` on `lhook.dylib`.
- [ ] **Step 2: Run `python3 Tests/lhook-roothide-tests.py` to verify RED**
- [ ] **Step 3: Implement `lhook_blacklist.h`, update `lhook_session.h`, `lhook.c`, `lhookctl.c`, `systemhook_icon.c`, `sbextissue.c`, `build.sh`**
- [ ] **Step 4: Run `python3 Tests/lhook-roothide-tests.py` AND `python3 Tests/lhook-session-tests.py` to verify GREEN**
- [ ] **Step 5: Commit**
  `git commit -m "feat(launchdhook): add dynamic jbroot discovery, pure-C app blacklist, and env self-cleanup"`

---

### Task 6: System Helpers (`l8boot`, `l8reboot`, `ddiwatch`) Dual-Mode RootHide Support (Wave 2)

**Files:**
- Modify: `device/boothelper/l8boot.c`
- Modify: `device/reboot/l8reboot.c`
- Modify: `device/ddiwatch/ddiwatch.c`
- Modify: `Tests/l8boot-tests.py`
- Modify: `Tests/l8reboot-tests.py`

**Interfaces:**
- Consumes: `device/common/l8_jbroot.h` (from Task 2) and `device/launchdhook/lhook_session.h` (note: `lhook_session.h` keeps existing `LHOOK_ENABLE_PATH` macro; `l8boot.c` and `l8reboot.c` call `l8_jbroot_discover` when compiled without test `-DLHOOK_ENABLE_PATH` override!).
- Produces:
  - `l8boot`: skips creating `/tmp/bin` & `/tmp/usr/bin` symlinks (and cleans stale symlinks) in roothide mode; resolves all `.lhook_autoenable`, `.lhook_enabled`, `.liter8-*` markers dynamically under `<jbroot>`; keeps 100% existing rootless behavior.
  - `l8reboot`: unlinks `<jbroot>/.lhook_enabled` via `l8_jbroot_discover()` in both modes; fails closed on mixed-mode `EEXIST`.
  - `ddiwatch`: resolves `<jbroot>/usr/bin/launchctl` dynamically via `l8_jbroot_discover()`.

- [ ] **Step 1: Add failing RootHide test cases to `Tests/l8boot-tests.py` and `Tests/l8reboot-tests.py`**
  - `Tests/l8boot-tests.py`: compile `l8boot.c` with `L8_JBROOT_APPS_DIR` + `L8_JBROOT_VAR_JB_PATH` + `L8_JBROOT_SKIP_UID_CHECK` (no static `L8BOOT_*` overrides): verify roothide `links` does NOT create `/tmp/bin` or `/tmp/usr/bin` (and removes pre-existing symlinks there!), while roothide `auto` arms `<jbroot>/.lhook_enabled` and detects `<jbroot>/.liter8-localauth` / `--with-sep` markers; verify rootless still creates `/tmp/bin`.
  - `Tests/l8reboot-tests.py`: compile `l8reboot.c` with `L8_JBROOT_APPS_DIR` + `L8_JBROOT_VAR_JB_PATH` + `L8_JBROOT_SKIP_UID_CHECK`: verify roothide unlinks `<jbroot>/.lhook_enabled` and mixed-mode `/var/jb` + `.jbroot-*` fails closed before `reboot3`.
  - Also verify `ddiwatch.c` compiles cleanly for iPhoneOS SDK (`arm64` + `arm64e`).
- [ ] **Step 2: Run `python3 Tests/l8boot-tests.py` and `python3 Tests/l8reboot-tests.py` to verify RED on new tests**
- [ ] **Step 3: Update `device/boothelper/l8boot.c`, `device/reboot/l8reboot.c`, `device/ddiwatch/ddiwatch.c`**
- [ ] **Step 4: Run `python3 Tests/l8boot-tests.py` and `python3 Tests/l8reboot-tests.py` to verify GREEN**
- [ ] **Step 5: Commit**
  `git commit -m "feat(device): support dynamic jbroot in l8boot, l8reboot, and ddiwatch"`

---

### Task 7: All 7 `TweakInject` Shims + `l8sepbag` (`dladdr`-based `l8_jbroot_from_dso` & `@rpath`) (Wave 2)

**Files:**
- Modify: `device/sepctkd/l8ctkd.m`, `device/sepctkd/l8sepbag.c`, `device/sepctkd/build.sh`
- Modify: `device/realactfix/l8act.m`, `device/realactfix/build.sh`
- Modify: `device/icloudfix/l8icloud.m`, `device/icloudfix/build.sh`
- Modify: `device/cdpfix/l8cdp.m`, `device/cdpfix/build.sh`
- Modify: `device/localauthfix/l8_hooking.h`, `device/localauthfix/build.sh`
- Modify: `device/personafix/l8persona.m`, `device/personafix/build.sh`
- Modify: `device/acmucfix/l8acmuc.m`, `device/acmucfix/build.sh`

**Interfaces:**
- Consumes: `device/common/l8_jbroot.h` (`l8_jbroot_from_dso`, `l8_jbroot_discover`, `l8_jbroot_join`).
- Produces:
  - All 7 shims resolve their `.liter8-*` markers (and `l8ctkd` / `l8sepbag` resolve `etc/l8sepbag.kb`) dynamically via `l8_jbroot_from_dso()` (cached once, zero directory scans in sandboxed daemons, zero Foundation in `l8acmuc.m`), while honoring existing compile-time `-DL8*_MARKER_PATH` overrides used by host tests.
  - All 7 `build.sh` scripts honor `LITER8_JB_MODE=roothide` (`-install_name @rpath/<name>.dylib`) vs default `rootless` (`-install_name /var/jb/usr/lib/TweakInject/<name>.dylib`).

- [ ] **Step 1: Update each shim and `build.sh` cleanly using `l8_jbroot.h`**
  - Keep `l8acmuc.m` strictly free of Foundation (`acmucfix/build.sh` links only `IOKit` + `objc`).
  - Keep existing `-DL8*_MARKER_PATH` / `-DLITER8_LOCALAUTH_MARKER` / `-DL8CTKD_BAG_PATH` macros working so every existing host test compiles and passes unchanged.
- [ ] **Step 2: Run ALL existing shim host tests + iPhoneOS SDK roothide build verification**
  - `bash device/icloudfix/build-host-test.sh`
  - `bash device/cdpfix/build-host-test.sh`
  - `bash device/sepctkd/build-host-test.sh`
  - `bash device/realactfix/build-host-test.sh`
  - `bash device/localauthfix/build.sh --host-test-only`
  - Compile-check `personafix` and `acmucfix` with `LITER8_JB_MODE=roothide` into `/tmp` and verify `otool -D` reports `@rpath/<name>.dylib`!
- [ ] **Step 3: Commit**
  `git commit -m "feat(tweaks): resolve markers and sepbag via l8_jbroot_from_dso in all TweakInject shims"`

---

### Task 8: Device Bootstrap, Payload Fetch, Provisioning, Finalize, Shell & Debugger Scripts + Guard Tests (Wave 3)

**Files:**
- Modify: `device/install_bootstrap.sh`
- Modify: `device/fetch_payloads.sh`
- Modify: `device/sshrd_provision.sh`
- Modify: `device/finalize.sh`
- Modify: `device/setup_shell.sh`
- Modify: `device/setup_debugger.sh`
- Modify: `device/shell/profile`
- Modify: `device/shell/zshrc`
- Modify: `tools/sshdev`
- Modify: `Tests/provision-guards-tests.py`

**Interfaces:**
- Consumes: `LITER8_JB_MODE` (`rootless`|`roothide`), `device/ellekit-roothide.pin`, `device/roothide_fixlinks.py`, `device/tweaksign/roothide-fixlinks.sh`, `device/tweaksign/tweaksign.sh`, pinned SHA-256 digests from Global Constraints.
- Produces: Full end-to-end `LITER8_JB_MODE=roothide` support across all device scripts, with 100% preserved rootless literal paths and guards.

- [ ] **Step 1: Add failing RootHide guard tests in `Tests/provision-guards-tests.py`**
  - Exercise `sshrd_provision.sh --check` and mutating runs with `LITER8_JB_MODE=roothide` against fake `sysvol` + `datavol` containing `containers/Bundle/Application/.jbroot-<16HEX>`:
    - Fails closed if `/mnt2/jb` exists in roothide mode.
    - Fails closed if `0` or `2` `.jbroot-*` dirs exist, or if `.jbroot-*` is a symlink or fails XOR checksum.
    - Verifies `Sileo.app` is installed in `<jbroot>/Applications/Sileo.app` and NOT `/mnt1/Applications/Sileo.app`.
    - Verifies `usr/lib/ellekit/.jbroot` and `usr/lib/TweakLoader.dylib -> ellekit/libinjector.dylib` relative symlink.
- [ ] **Step 2: Run `python3 Tests/provision-guards-tests.py` to verify RED on new tests**
- [ ] **Step 3: Implement RootHide mode branches in all 9 scripts (`install_bootstrap.sh`, `fetch_payloads.sh`, `sshrd_provision.sh`, `finalize.sh`, `setup_shell.sh`, `setup_debugger.sh`, `shell/profile`, `shell/zshrc`, `tools/sshdev`)**
  - Enforce every Builder Check ruling from the spec:
    - `install_bootstrap.sh`: mutual exclusion (`/mnt2/jb` vs `.jbroot-*`), CSPRNG XOR-checksummed `.jbroot-<16-UPPERCASE-HEX>`, pinned `ROOTHIDE_BOOTSTRAP_SHA256`, Python `tarfile` preflight (`6,597` entries, `8` setuids, UIDs in `{0, 501}`), host `roothide_fixlinks.py` before repacking `.tar.gz`, `.installed_usbl8r` + `.thebootstrapped`.
    - `fetch_payloads.sh`: `payload-roothide/` staging, `ellekit-roothide.pin` (`0x0 -> 0x2` re-sign), `Sileo 2.5.1-14` (`ba1e5c2f...`, skip rootless binary patch, verify `libroothide` linkage, strip `get-task-allow` & re-sign 8 entitlements `0x2`, `giveMeRoot` `04755`, stage `sileo-roothide.deb` + `Sileo.app`), `libkrw0-dummy.deb`, skip rootless `uicache27`/`debugserver-16`/`trollstorehelper27`.
    - `sshrd_provision.sh`: discover unique validated `.jbroot-<16HEX>`, forbid `/mnt2/jb`, keep `uikittools 2.1.8` `uicache`, place `Sileo.app` in `<jbroot>/Applications/Sileo.app`, synthesize `.jbroot` symlinks, full `--check` verification.
    - `finalize.sh`: preserve exact rootless literal lines (`NO_PASSWORD_PROMPT=1 /var/jb/bin/sh /var/jb/prep_bootstrap.sh`, `/var/jb/usr/bin/uicache -a`, `/var/jb/usr/bin/l8reboot`) in rootless branch! In roothide branch: `dpkg -i` `ellekit_1.2-3`, `libkrw0-dummy.deb`, `sileo-roothide.deb`; overlay 8-entitlement `Sileo.app` + `apt-mark hold org.coolstar.sileo`; install & run `roothide-fixlinks` + `tweaksign` dpkg hooks; verify `ellekit` via `dpkg-query` + `flags=0x2`; run guarded `uicache -a` AND `uicache -p "$JBROOT/Applications/Sileo.app"`; arm `--with-sep` markers/keybag inside `<jbroot>`; install `<jbroot>/usr/bin/l8reboot` + `.lhook_autoenable`.
    - `setup_shell.sh`, `shell/profile`, `shell/zshrc`, `tools/sshdev`: dynamic `JBROOT` PATH discovery without `/tmp/bin`.
    - `setup_debugger.sh`: in roothide mode, `apt-get install -y debugserver-16`, re-sign with `debugserver.ent`, run `roothide-fixlinks`, skip TrollStore Lite cleanly.
- [ ] **Step 4: Run `bash -n` on all modified shell scripts + `python3 Tests/provision-guards-tests.py`, `python3 Tests/python-workflow-tests.py`, and `bash Tests/l8reboot-provision-assert.sh` to verify GREEN**
- [ ] **Step 5: Commit**
  `git commit -m "feat(device): implement RootHide mode across bootstrap, provision, finalize, shell, and debugger scripts"`

---

### Task 9: `Makefile` Test Wiring & Operator/Architecture Documentation (Wave 3)

**Files:**
- Modify: `Makefile`
- Create: `docs/ROOTHIDE_MODE.md`
- Modify: `README.md`
- Modify: `CODEBASE_GUIDE.md`
- Modify: `device/README.md`
- Modify: `docs/USING_TWEAKS.md`

**Interfaces:**
- Consumes: New test scripts from Tasks 2, 3, 4, 5 (`Tests/l8-jbroot-tests.py`, `Tests/roothide-fixlinks-tests.py`, `Tests/roothide-workflow-tests.py`, `Tests/lhook-roothide-tests.py`).
- Produces:
  - `Makefile`: wires all 4 new RootHide test suites into `integration:`.
  - `docs/ROOTHIDE_MODE.md`: complete operator runbook & architecture guide (explicitly labeling all on-device RootHide execution **hardware-unverified**, documenting A13 TXM vs A12 `22H390` PPL ObjC-only hooking limit, `lhookctl blacklist`, SSH PATH without `/tmp/bin`, and emergency SSH recovery).
  - Updated `README.md`, `CODEBASE_GUIDE.md`, `device/README.md`, `docs/USING_TWEAKS.md` cross-linking RootHide mode cleanly without altering rootless defaults.

- [ ] **Step 1: Wire new test suites into `Makefile` (`integration:` target)**
- [ ] **Step 2: Write `docs/ROOTHIDE_MODE.md` and update `README.md`, `CODEBASE_GUIDE.md`, `device/README.md`, `docs/USING_TWEAKS.md`**
- [ ] **Step 3: Verify `Makefile` syntax and links**
- [ ] **Step 4: Commit**
  `git commit -m "docs: add RootHide mode guide and wire RootHide host tests into Makefile"`
