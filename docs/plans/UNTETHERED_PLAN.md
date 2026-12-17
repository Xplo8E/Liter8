# Semi-Tethered On-Device Userspace Reboot Implementation Plan

- **Spec:** [`docs/superpowers/specs/2026-12-17-untethered-design.md`](../superpowers/specs/2026-12-17-untethered-design.md)
- **Merge-base SHA:** `99ad7b40713dd314b6f87f6bc3f43b52e6b76ade`
- **Branch:** `t3/014e354a`

## Global Constraints

1. **No hardware mutation:** Never run `fw restore-cfw`, `fw boot`, `fw boot-rd`, `idevicerestore`, USB transports, or device provisioning against a phone.
2. **Fail-closed & no overclaiming:** Never call `reboot(2)` or `kill(1, SIGTERM)` in `l8reboot`; never claim hardware verification without an operator run; never make userspace reboot default-on anywhere.
3. **Exact binary/entitlement contract for `l8reboot`:**
   - Binary path on device: `/usr/local/bin/l8reboot`
   - Wrapper path on device: `/var/jb/usr/bin/l8reboot` (POSIX `#!/bin/sh`, mode `0755`, root-owned, `exec /usr/local/bin/l8reboot "$@"`)
   - Pinned SHA-256 state file: `/private/var/root/.liter8/l8reboot.sha256` (SSHRD mount path `/mnt2/root/.liter8/l8reboot.sha256`, dir `0700`, file `0600`, root-owned, single 64-lowercase-hex line)
   - Architectures: universal `arm64` + `arm64e`, `-miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror`
   - Signing: ad-hoc `ldid -Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc`
   - Entitlements (`device/reboot/l8reboot.entitlements`): `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`); MUST NOT include `get-task-allow` or `task_for_pid-allow`; MUST NOT have `__interpose` section.
   - Userspace reboot API: `extern int reboot3(uint64_t flags, ...);` with `#define RB2_USERREBOOT 0x2000000000000000ULL`.
   - Kernel identity check: `uname(&u)` `u.version` contains `"/PATCHED_ARM64_"`.
   - Pre-reboot session cleanup: unlink `LHOOK_ENABLE_PATH` (`/var/jb/.lhook_enabled`), ignoring `ENOENT`, failing closed on any other `errno`.
4. **Swift/Python boundary (`AGENTS.md`):** Swift validates firmware identity, options, and dispatches `LITER8_FW_ACTION=userspace-reboot` to `scripts/device_userspace_reboot.py`; Python contains zero binary offsets or device-class decision trees.
5. **Sensitive data:** Never print passwords, ECIDs, nonces, serial numbers, or tickets in logs, errors, or tests.

---

## Task 1: Native `l8reboot` Helper, Wrapper, Build Script, and Host/SDK Tests

### Files to Create
- `device/reboot/l8reboot.c`
- `device/reboot/l8reboot.entitlements`
- `device/reboot/build.sh`
- `device/reboot/l8reboot-wrapper.sh`
- `Tests/l8reboot-tests.py`

### Requirements
1. **`device/reboot/l8reboot.c`:**
   - Include `../launchdhook/lhook_session.h` (for `LHOOK_ENABLE_PATH` and `lhook_session_enabled()`).
   - Declare `extern int reboot3(uint64_t flags, ...);` and `#define RB2_USERREBOOT 0x2000000000000000ULL`.
   - Support compile-time test macros (matching `device/boothelper/l8boot.c` style):
     - `L8REBOOT_UNAME_VERSION`: optional `const char *` override for `uname(&u).version`.
     - `L8REBOOT_REQUIRE_ROOT`: default `1`; when `0`, skips `geteuid() != 0` refusal for unprivileged host tests.
     - `L8REBOOT_DRY_RUN`: default `0`; when `1`, prints `DRY_RUN: reboot3(0x2000000000000000)` and returns `0` instead of calling `reboot3`.
   - CLI interface:
     - `l8reboot status`: prints `JAILBROKEN` (exit `0`) when `strstr(version, "/PATCHED_ARM64_") != NULL`, else `NOT_JAILBROKEN` (exit `1`), followed by a second diagnostic line showing `euid=<uid> lhook_session=<on|off>`.
     - `l8reboot` (no args):
       1. If `L8REBOOT_REQUIRE_ROOT && geteuid() != 0`, print clear error to stderr and exit `1`.
       2. If `!is_patched_kernel()`, print clear error to stderr (`refusing userspace reboot: kernel is not Liter8-patched`) and exit `1`.
       3. `unlink(LHOOK_ENABLE_PATH)`: if it fails with `errno != ENOENT`, print error to stderr and exit `1`.
       4. Call `reboot3(RB2_USERREBOOT)` (or dry-run print when `L8REBOOT_DRY_RUN`). If `reboot3` returns non-zero, print error with `errno` to stderr and exit `1`.
     - Any other arguments: print `usage: l8reboot [status]` to stderr and exit `2`.
   - Never call `reboot()` or `kill(1, SIGTERM)`.
2. **`device/reboot/l8reboot.entitlements`:**
   - XML plist with `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`).
3. **`device/reboot/build.sh`:**
   - Executable (`chmod +x`), modeled on `device/boothelper/build.sh` and `device/ddiwatch/build.sh`.
   - Resolves `LDID` (`../../tools/ldid_macosx_arm64`, fallback `command -v ldid`) and `SDK` (`${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}`).
   - Compiles `l8reboot.c` with `xcrun clang -isysroot "$SDK" -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror -I ../launchdhook l8reboot.c -o l8reboot`.
   - Signs with `"$LDID" -Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc l8reboot`.
   - Verifies: `lipo -archs` has `arm64` and `arm64e`; `codesign -dv` has `flags=0x2(adhoc)` and `Identifier=com.liter8.l8reboot`; `codesign -v l8reboot` passes; `"$LDID" -e l8reboot` contains `com.apple.private.xpc.launchd.userspace-reboot` and `platform-application` and does NOT contain `get-task-allow` or `task_for_pid-allow`; `otool -arch arm64 -l` and `-arch arm64e -l` have no `__interpose` section.
4. **`device/reboot/l8reboot-wrapper.sh`:**
   - Executable (`chmod +x`), `#!/bin/sh`, `set -eu`.
   - Checks `[ -x /usr/local/bin/l8reboot ]`; if missing, prints clear error to stderr (`l8reboot: /usr/local/bin/l8reboot not found (run fw provision first)`) and exits `127`.
   - Runs `exec /usr/local/bin/l8reboot "$@"`.
5. **`Tests/l8reboot-tests.py`:**
   - Executable (`chmod +x`), standard `unittest`.
   - Host-compiled behavioral tests (compiling `device/reboot/l8reboot.c` for macOS host into a temp dir with test macros):
     - `status` exits 0 and prints `JAILBROKEN` when `L8REBOOT_UNAME_VERSION` contains `/PATCHED_ARM64_T8030`.
     - `status` exits 1 and prints `NOT_JAILBROKEN` on stock `RELEASE_ARM64_T8030`.
     - Default mode refuses on stock kernel (exit 1, does not unlink `.lhook_enabled`).
     - Default mode refuses when non-root (`L8REBOOT_REQUIRE_ROOT=1` as non-root user, exit 1).
     - Default mode with patched kernel + `L8REBOOT_REQUIRE_ROOT=0` + `L8REBOOT_DRY_RUN=1` unlinks `.lhook_enabled` and prints `DRY_RUN: reboot3(0x2000000000000000)` and exits 0.
     - Default mode succeeds when `.lhook_enabled` does not exist (`ENOENT`).
     - Invalid args exit 2 with usage message.
   - iOS SDK cross-compile + Mach-O/signature verification test:
     - Runs `device/reboot/build.sh` in a temp copy (or cleans up `device/reboot/l8reboot` so the worktree stays clean!) — IMPORTANT: never leave an untracked `device/reboot/l8reboot` binary in the git tree after the test!
     - Asserts universal `arm64`+`arm64e`, `flags=0x2(adhoc)`, `Identifier=com.liter8.l8reboot`, `codesign -v`, exact entitlements (`com.apple.private.xpc.launchd.userspace-reboot` and `platform-application`, no `get-task-allow`, no `task_for_pid-allow`), and no `__interpose` section. Skips cleanly if no iPhoneOS SDK is present.

### Verification
- `python3 Tests/l8reboot-tests.py` passes with 0 failures and clean `git status` (no leftover build artifacts).

---

## Task 2: Provisioning (`fetch_payloads.sh`, `sshrd_provision.sh`) and Finalize (`finalize.sh`) Integration + Structural Tests

### Files to Modify / Create
- `device/fetch_payloads.sh`
- `device/sshrd_provision.sh`
- `device/finalize.sh`
- `Tests/l8reboot-provision-assert.sh` (new executable bash test)

### Requirements
1. **`device/fetch_payloads.sh`:**
   - Add `l8reboot` build step right beside `l8boot`: invokes `reboot/build.sh` to build `reboot/l8reboot` (universal `arm64`+`arm64e`, ad-hoc signed) and verifies it exists, is ad-hoc signed, and passes `codesign -v`.
2. **`device/sshrd_provision.sh`:**
   - Require `reboot/l8reboot` alongside `boothelper/l8boot`.
   - Install `/mnt1/usr/local/bin/l8reboot` atomically using the exact existing pattern: upload to `.usbl8r-new`, read back to `payload/.work/`, compare SHA-256 + `codesign -v`, `chmod 0755`, `mv -f`, and verify post-move readback.
   - Write the 64-hex SHA-256 of `reboot/l8reboot` to `/mnt2/root/.liter8/l8reboot.sha256` (`mkdir -p /mnt2/root/.liter8 && chmod 0700 /mnt2/root/.liter8`, atomic temp file + `chmod 0600` + `mv -f`, verified by readback).
   - In `verify` (`--check`), read back `/mnt1/usr/local/bin/l8reboot` (SHA-256 + `codesign -v` against local `reboot/l8reboot`) and `/mnt2/root/.liter8/l8reboot.sha256` (exact SHA-256 match, mode `0600`, UID 0), reporting via `note()` so any mismatch fails closed.
3. **`device/finalize.sh`:**
   - Compute pinned SHA-256 of bundled `reboot/l8reboot-wrapper.sh`.
   - In normal run: install `reboot/l8reboot-wrapper.sh` atomically to `/var/jb/usr/bin/l8reboot` (`chown 0:0`, `chmod 0755`) and verify readback SHA-256.
   - In `--check`: verify `/var/jb/usr/bin/l8reboot` exists, is regular file, UID 0, mode `0755`, and matches bundled `reboot/l8reboot-wrapper.sh` SHA-256.
4. **`Tests/l8reboot-provision-assert.sh`:**
   - Executable bash test (modeled on `Tests/cli_assert.sh`, explicitly labeled as source-level structural evidence) asserting:
     - `device/fetch_payloads.sh` builds `reboot/l8reboot`.
     - `device/sshrd_provision.sh` installs `/mnt1/usr/local/bin/l8reboot` with `.usbl8r-new` staging, SHA-256 readback, `codesign -v`, writes `/mnt2/root/.liter8/l8reboot.sha256`, and checks both in `verify`.
     - `device/finalize.sh` installs `/var/jb/usr/bin/l8reboot` from `reboot/l8reboot-wrapper.sh` with SHA-256 readback and checks it in `--check`.
     - `sh -n` syntax check passes on `device/fetch_payloads.sh`, `device/sshrd_provision.sh`, `device/finalize.sh`, `device/reboot/build.sh`, and `device/reboot/l8reboot-wrapper.sh`.

### Verification
- `bash Tests/l8reboot-provision-assert.sh` exits 0.
- `python3 Tests/provision-guards-tests.py` (check if it runs without PyUSB; run it if so and confirm no regressions).

---

## Task 3: Swift CLI `liter8 fw userspace-reboot [--check]` Wiring and CLI Tests

### Files to Modify
- `Sources/Liter8CLI/FirmwareCommands.swift`
- `Sources/Liter8CLI/FirmwareWorkflowRunner.swift`
- `Sources/Liter8CLI/FirmwareScriptRunner.swift`
- `Tests/cli_assert.sh`
- `Tests/Liter8CoreTests/` (add/update unit test if `FirmwareScriptRunner` / `FirmwareWorkflowRunner` has tests)

### Requirements
1. **`Sources/Liter8CLI/FirmwareCommands.swift`:**
   - Add `UserspaceReboot` subcommand to `FirmwareCommand.subcommands` with `commandName: "userspace-reboot"`, abstract describing semi-tethered userspace reboot over normal-boot SSH.
   - Use `FirmwareCommonOptions`, `FirmwarePreparedOptions`, and `CheckOnlyOption` (mirroring `Finalize` and `SetupShell` verbatim).
   - Call `runPreparedFirmwareAction("userspace-reboot", common: common, prepared: prepared, checkOnly: check.check)`.
2. **`Sources/Liter8CLI/FirmwareWorkflowRunner.swift`:**
   - Ensure `"userspace-reboot"` is accepted in `runPreparedAction` (same validation as `"finalize"` / `"setup-shell"`, no `LITER8_LAUNCHD_*` rootfs-only env vars).
3. **`Sources/Liter8CLI/FirmwareScriptRunner.swift`:**
   - Map `"userspace-reboot"` to `"scripts/device_userspace_reboot.py"` in the action-to-script table and in `fw actions` output if applicable.
4. **`Tests/cli_assert.sh`:**
   - Assert `fw --help` lists `userspace-reboot`.
   - Assert `fw userspace-reboot --help` names `--check`.
   - Assert negative option isolation (`fw userspace-reboot --ticket /tmp/x` or `--serial` fails at parse time).

### Verification
- `swift build` exits 0.
- `make test` exits 0 with all existing tests passing (and any new Swift test passing).
- `bash Tests/cli_assert.sh` (or the relevant sub-assertions) passes.

---

## Task 4: Python Orchestration `scripts/device_userspace_reboot.py` and Mocked-SSH Tests

### Files to Create / Modify
- `scripts/device_userspace_reboot.py`
- `Tests/userspace-reboot-tests.py` (standalone runnable without PyUSB)
- `Tests/python-workflow-tests.py` (add `UserspaceRebootTests` importing from `device_userspace_reboot`)

### Requirements
1. **`scripts/device_userspace_reboot.py`:**
   - Loads `Context.load()`, checks `LITER8_FW_ACTION == "userspace-reboot"`, reads `check_only = (os.environ.get("LITER8_CHECK_ONLY") == "1")`.
   - SSH transport: uses `LITER8_SSH_HOST` (default `localhost`), `LITER8_SSH_PORT` (default `2222`), `askpass-sshpass` from `context.resources / "device/askpass-sshpass"` with Dropbear SSH options (`-o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr`, `-o StrictHostKeyChecking=no`, `-o UserKnownHostsFile=/dev/null`, `-o ConnectTimeout=5`).
   - Automatically starts `iproxy 2222:22` if probing default `localhost:2222` fails, and always terminates it in `finally` (never leaving an orphan `iproxy`).
   - Refuses SSHRD: runs `/sbin/mount` and fails closed if output contains `md0 on /`.
   - Preflight checks (both `--check` and normal mode):
     1. `/usr/local/bin/l8reboot` is executable.
     2. Reads `/private/var/root/.liter8/l8reboot.sha256` (must be a single 64-lowercase-hex digest) and compares against live SHA-256 of `/usr/local/bin/l8reboot` read back over SSH (using Python's `hashlib.sha256` on the downloaded bytes, since the device System volume may lack `shasum`!).
     3. `/var/jb/usr/bin/l8reboot` is executable.
     4. `/usr/local/bin/l8reboot status` exits 0 and first line is `JAILBROKEN`.
   - In `--check` mode: prints a clear status summary (including an explicit note that `--check` verifies readiness only and does not prove hardware `reboot3` execution) and exits 0 without triggering reboot.
   - In normal mode:
     1. Records pre-reboot count of `=== jbboot start ===` lines in `/var/mobile/jbboot.log` and whether `/var/jb/.lhook_autoenable` exists.
     2. Executes `/usr/local/bin/l8reboot` over SSH. If the command exits cleanly (0) or the SSH connection drops (typical `255` on userspace reboot teardown), proceed to polling; if `l8reboot` returns a non-zero refusal (e.g. exit 1 with refusal stderr), fail closed immediately without polling.
     3. Polls Dropbear SSH at `poll_interval=5.0`s up to `timeout=600.0`s (both injectable parameters for unit tests!) until SSH responds and `/sbin/mount` confirms normal boot (not `md0 on /`). (Restarts `iproxy` if it died during teardown.)
     4. Post-reboot verification:
        - `/usr/local/bin/l8reboot status` exits 0 and prints `JAILBROKEN`.
        - `/var/mobile/jbboot.log` has strictly more `=== jbboot start ===` lines than before reboot.
        - `ps aux` (or `ps -ax`) shows `pfwatch` running.
        - Reports whether `/var/jb/.lhook_autoenable` is present (so `l8boot` will re-enable injection after SpringBoard settles).
2. **`Tests/userspace-reboot-tests.py` and `Tests/python-workflow-tests.py`:**
   - Test with mocked SSH/transport layer (no device, no network, no PyUSB required for `Tests/userspace-reboot-tests.py`):
     - `--check` passes and never invokes `/usr/local/bin/l8reboot` without `status`.
     - Refuses SSHRD (`md0 on /`).
     - Refuses when `/usr/local/bin/l8reboot status` returns `NOT_JAILBROKEN`.
     - Refuses when `/usr/local/bin/l8reboot` SHA-256 mismatches `/private/var/root/.liter8/l8reboot.sha256` or pin file is missing/malformed.
     - Refuses when `/var/jb/usr/bin/l8reboot` is missing.
     - Normal mode succeeds when `l8reboot` disconnects SSH (rc 255), Dropbear returns on poll #2, `jbboot.log` count increments, `pfwatch` is running, and `l8reboot status` is `JAILBROKEN`.
     - Normal mode fails closed when `jbboot.log` count did not increment after reboot.
     - Normal mode fails closed when Dropbear does not return before timeout.

### Verification
- `python3 Tests/userspace-reboot-tests.py` exits 0 with all tests passing.

---

## Task 5: Documentation Updates and Operator-Only Runbook

### Files to Modify / Create
- `README.md`
- `device/README.md`
- `CODEBASE_GUIDE.md`
- `docs/BACKLOG.md`
- `docs/runs/UNTETHERED_RUNBOOK.md` (new)

### Requirements
1. **`README.md`:**
   - Change subtitle (`Tethered iOS 27 jailbreak...` -> `Semi-tethered iOS 27 jailbreak...`).
   - Change boot badge (`boot-tethered-orange` -> `boot-semi--tethered-orange`).
   - Update the `[!IMPORTANT]` callout to state plainly: **Semi-tethered.** Userspace reboots (`l8reboot` / `fw userspace-reboot`) keep the patched kernel and jailbreak without the Mac or RP2350 (hardware-unverified until run on device); a **full reboot** (power-off, battery drain, panic, DFU) boots stock and still requires `fw boot` from a Mac with the RP2350.
   - Add a brief link to `docs/runs/UNTETHERED_RUNBOOK.md` under Docs.
2. **`device/README.md`:**
   - Document `/usr/local/bin/l8reboot` (`reboot/`), `/private/var/root/.liter8/l8reboot.sha256`, `/var/jb/usr/bin/l8reboot` installed by `fw finalize`, and `liter8 fw userspace-reboot [--check]`.
3. **`CODEBASE_GUIDE.md`:**
   - Mention `device/reboot/` / `fw userspace-reboot` where device helpers or commands are summarized (minimal, accurate update).
4. **`docs/BACKLOG.md`:**
   - Add an entry for an on-device launcher app icon for `l8reboot` (explicit non-goal of the current semi-tethered userspace-reboot work).
5. **`docs/runs/UNTETHERED_RUNBOOK.md`:**
   - Clearly marked **OPERATOR-ONLY — no agent runs this**.
   - Exact operator commands in order (from already-provisioned device: `fw provision --check`, `fw finalize --check`, `fw userspace-reboot --check`, `fw userspace-reboot`, plus the **device-only** route `sudo /var/jb/usr/bin/l8reboot` from a terminal app with no Mac, and the **any-computer SSH** route).
   - **"What still needs the Mac + RP2350"** section (full reboot, power loss, forced DFU, iOS update, recovery from hung userspace reboot — explicitly citing E07's prior `launchctl reboot userspace` black-screen/USB-dead observation in `docs/aks-research/E07-passcode-milestone-recon.md:171-173`).
   - Numbered **Hardware-Unverified** list with the **smallest discriminating on-device test** for each:
     1. `reboot3(RB2_USERREBOOT)` with `com.apple.private.xpc.launchd.userspace-reboot` + `platform-application` entitlements accepted by iOS 27 `launchd` on an ad-hoc System binary (and whether `launchd` needs/rejects `platform-application`).
     2. `com.jbboot` launchd-cache job re-running after PID 1 re-exec (`=== jbboot start ===` appended to `/var/mobile/jbboot.log`).
     3. `lhook` injection re-establishing safely after pre-reboot `.lhook_enabled` unlink + `l8boot` 20s SpringBoard settle (and not triggering early-boot crash/black screen).
     4. Dropbear launchd job returning and accepting SSH on port 22 after userspace reboot.
     5. Kernel persona 99 surviving and `personaalloc` tolerating pre-existing persona 99 without failing `jbboot.sh`.
     6. Provisioned userland shims (pairing fallback `l8pair`, Wi-Fi `l8wifi`, `l8coreauth`, `l8remotepairing`, `sbextissue` icon token, `pfwatch`, `ddiwatch`) remaining healthy when the kernel is NOT fresh.
     7. SpringBoard / Setup not re-running first-boot behavior, and display/USB staying alive (unlike E07).
     8. Sealed System launchd cache verification (`e1a88838...` hash guard) remaining undisturbed.
     9. Stock-boot behavior after a full cold reboot with Liter8 provisioning on disk (whether it boots stock cleanly or needs `fw boot` to recover).

### Verification
- Confirm all internal markdown links resolve, no sensitive data, no overclaiming of hardware verification.
