# Semi-Tethered On-Device Userspace Reboot Implementation Plan

- **Spec:** [`docs/superpowers/specs/2026-12-17-untethered-design.md`](../superpowers/specs/2026-12-17-untethered-design.md)
- **Merge-base SHA:** `99ad7b40713dd314b6f87f6bc3f43b52e6b76ade`
- **Branch:** `t3/014e354a`
- **Target hardware & firmware:** **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 T8020, `chipID 0x8020`, `boardID 0x1A`) on iOS 18.7.12 (`22H390`)**, kernel `xnu-11417.140.69.706.66~1` (`RELEASE_ARM64_T8020`), iBoot `11881.140.96` (`iBoot-11881.140.96.700.4`)
- **Validation status:** `iphone11,6-d331pap-22H390` is `.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed ([`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`](../runs/docs/runs/IPHONE11_6_22H390_RUNBOOK.md) predates the maintainer's run)

## Binding Operator Correction Ruling

- **Ruling:** Retarget the research notes (`docs/research/UNTETHERED_*.md`), design spec (`docs/superpowers/specs/2026-12-17-untethered-design.md`), this implementation plan (`docs/plans/UNTETHERED_PLAN.md`), the operator runbook (`docs/runs/UNTETHERED_RUNBOOK.md`), and user documentation (`README.md`, `device/README.md`, `CODEBASE_GUIDE.md`) to **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 T8020) on iOS 18.7.12 (`22H390`, kernel `xnu-11417.140.69.706.66~1`, iBoot `11881.140.96`)**, add `--board d331pap --experimental` acceptance/refusal test coverage for `fw userspace-reboot` in `Tests/fw-workflow-integration.sh`, keep `Tests/l8reboot-tests.py` and `Tests/l8reboot-provision-assert.sh` wired in `Makefile`, keep all device-agnostic C/Python/Swift logic intact, and **never** promote `iphone11,6-d331pap-22H390` past `.experimental` or claim hardware verification without an operator device run.
- **Why:** Explicit operator correction overriding the initial brief's `n104ap`/iOS 27 framing so every specification, plan, runbook, and integration gate matches the real target hardware.
- **Cost if wrong:** None (explicit operator override); runtime C/Python helpers remain portable across `T8020` (`22H390`) and `T8030` (`n104ap`).

---

## Global Constraints

1. **No hardware mutation:** Never run `fw restore-cfw`, `fw boot`, `fw boot-rd`, `fw provision`, `fw finalize`, `fw userspace-reboot`, `idevicerestore`, or USB transports against a phone.
2. **Fail-closed & no overclaiming:** Never call `reboot(2)` or `kill(1, SIGTERM)` in `l8reboot`; never claim hardware verification or stock cold-boot behavior without an operator run (the `d331pap` restore and boot are maintainer-reported without a `docs/runs/` record; the userspace-reboot path has had no device run; `iphone11,6-d331pap-22H390` stays `.experimental`); never make userspace reboot default-on anywhere. A full reboot still requires the Mac + RP2350 (`fw boot --board d331pap --experimental`).
3. **A12 T8020 / iOS 18.7.12 (`22H390`) architectural & profile constraints:**
   - **PPL, no SPTM/TXM/PMP:** `iphone11,6-d331pap-22H390` uses **PPL** (`kernel-ppl-trust-cache` and `kernel-ppl-restricted-entitlements` via `ios18_7_12-22H390-d331`) and sends `StaticTrustCache` (`trst`) on normal boot (`normalBootUsesStaticTrustCache: true`), with `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]` (`WCHFirmwareUpdater` ships and stays mandatory), and `preservesIM4PCompression: true`.
   - **No `kernel-codesign-invalid` relaxation in `boot-jit` for `xnu-11417`:** `kernel-boot-jit` on `22H390` omits `ppl-allow-invalid`, `vm-fault-cs-bypass`, and `vm-map-protect` (no `kernel-codesign-invalid` variant is registered), so runtime tweaks that rewrite signed executable pages are expected to fail with `CODESIGNING / Invalid page`. `supportsTFP0KernelTaskPort` is now `true` on the shared `22H390` kernel profile (resolver-verified; no device runtime run yet), so `--tfp0` and `--with-sep --tfp0` are accepted and select `boot-tfp0` / `boot-sep-tfp0`.
   - **`22H390` `/sbin/launchd` load-command shape & rootfs guards:** `22H390` `/sbin/launchd` (`e2323c09df447b6d57bc3d9132be82f7186af167a656921212ca9880e29dea06`) leaves 16 bytes of load-command slack, requiring `patch_launchd.py --reclaim-metadata` (dropping `LC_FUNCTION_STARTS` and `LC_DATA_IN_CODE` for the 40-byte `LC_LOAD_WEAK_DYLIB` `/usr/lib/lhook` command), `resign_pagehashes.py`, `verify_diff.py`, and the four measured `22H390` guards (`launchdSHA256` `e2323c09…`, `launchdCacheSHA256` `e1a88838…`, `628` daemons, `58` Setup controllers).
   - **Multi-board & `.experimental` gating:** The `22H390` IPSW carries `d321ap`, `d331ap`, and `d331pap`; every `fw` command (including `fw userspace-reboot`) must enforce `--board d331pap --experimental` and refuse without both flags.
   - **Explicit contrast labeling:** Every `n104ap`/iOS 27 observation (including E07 `launchctl reboot userspace` black-screen/USB-dead in `docs/aks-research/E07-passcode-milestone-recon.md:171-173`, TXM `boot-permissive` on A13, `RestoreTrustCache` normal boot, `48`-byte launchd slack, `ibss-skip-display-init`, `kernel-codesign-invalid`, and normal-boot `ddiwatch`/`l8wifi`/`l8pair`/`l8coreauth`/`l8remotepairing` behavior) must be labeled `"measured on n104, UNVERIFIED on d331"`.
4. **Exact binary/entitlement contract for `l8reboot`:**
   - Binary path on device: `/usr/local/bin/l8reboot`
   - Wrapper path on device: `/var/jb/usr/bin/l8reboot` (POSIX `#!/bin/sh`, mode `0755`, root-owned, `exec /usr/local/bin/l8reboot "$@"`)
   - Pinned SHA-256 state file: `/private/var/root/.liter8/l8reboot.sha256` (SSHRD mount path `/mnt2/root/.liter8/l8reboot.sha256`, dir `0700`, file `0600`, root-owned, single 64-lowercase-hex line)
   - Architectures: universal `arm64` + `arm64e`, `-miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror`
   - Signing: ad-hoc `ldid -Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc`
   - Entitlements (`device/reboot/l8reboot.entitlements`): `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`); MUST NOT include `get-task-allow` or `task_for_pid-allow`; MUST NOT have `__interpose` section.
   - Userspace reboot API: `extern int reboot3(uint64_t flags, ...);` with `#define RB2_USERREBOOT 0x2000000000000000ULL`.
   - Kernel identity check: `uname(&u)` `u.version` contains `"/PATCHED_ARM64_"` (matching `"/PATCHED_ARM64_T8020"` on `22H390` `xnu-11417`, and `"/PATCHED_ARM64_T8030"` on `n104` — *measured on n104, UNVERIFIED on d331*).
   - Pre-reboot session cleanup: unlink `LHOOK_ENABLE_PATH` (`/var/jb/.lhook_enabled`), ignoring `ENOENT`, failing closed on any other `errno`.
5. **Swift/Python boundary (`AGENTS.md`):** Swift validates `BuildManifest.plist` identity, enforces `--board` and `--experimental`, writes `context.json` (schema 3), and dispatches `LITER8_FW_ACTION=userspace-reboot` to `scripts/device_userspace_reboot.py`; Python contains zero binary offsets or device-class decision trees.
6. **Sensitive data:** Never print passwords, ECIDs, nonces, serial numbers, pairing records, or tickets in logs, errors, or tests.

---

## Task 1: Native `l8reboot` Helper, Wrapper, Build Script, Makefile Wiring, and Host/SDK Tests

### Files
- `device/reboot/l8reboot.c` (created)
- `device/reboot/l8reboot.entitlements` (created)
- `device/reboot/build.sh` (created)
- `device/reboot/l8reboot-wrapper.sh` (created)
- `Tests/l8reboot-tests.py` (created)
- `Makefile` (updated `integration:` target)

### Requirements
1. **`device/reboot/l8reboot.c`:**
   - Include `../launchdhook/lhook_session.h` (for `LHOOK_ENABLE_PATH` and `lhook_session_enabled()`).
   - Declare `extern int reboot3(uint64_t flags, ...);` and `#define RB2_USERREBOOT 0x2000000000000000ULL`.
   - Support compile-time test macros (matching `device/boothelper/l8boot.c` style):
     - `L8REBOOT_UNAME_VERSION`: optional `const char *` override for `uname(&u).version`.
     - `L8REBOOT_REQUIRE_ROOT`: default `1`; when `0`, skips `geteuid() != 0` refusal for unprivileged host tests.
     - `L8REBOOT_DRY_RUN`: default `0`; when `1`, prints `DRY_RUN: reboot3(0x2000000000000000)` and returns `0` instead of calling `reboot3`.
   - CLI interface:
     - `l8reboot status`: prints `JAILBROKEN` (exit `0`) when `strstr(version, "/PATCHED_ARM64_") != NULL` (covering `"/PATCHED_ARM64_T8020"` on `22H390` `xnu-11417`), else `NOT_JAILBROKEN` (exit `1`), followed by `euid=<uid> lhook_session=<on|off>`.
     - `l8reboot` (no args):
       1. If `L8REBOOT_REQUIRE_ROOT && geteuid() != 0`, print clear error to stderr and exit `1`.
       2. If `!is_patched_kernel()`, print `l8reboot: refusing userspace reboot: kernel is not Liter8-patched` to stderr and exit `1`.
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
   - Checks `[ -x /usr/local/bin/l8reboot ]`; if missing, prints `l8reboot: /usr/local/bin/l8reboot not found (run fw provision first)` to stderr and exits `127`.
   - Runs `exec /usr/local/bin/l8reboot "$@"`.
5. **`Tests/l8reboot-tests.py` & `Makefile`:**
   - Host-compiled behavioral tests (macro-injected `L8REBOOT_UNAME_VERSION` with `"/PATCHED_ARM64_..."`, real host `uname`, `LHOOK_ENABLE_PATH`, `L8REBOOT_REQUIRE_ROOT`, `L8REBOOT_DRY_RUN`): `status` on patched vs stock kernel + active/stale/absent `.lhook_enabled`, stock-kernel refusal without unlinking `.lhook_enabled`, non-root refusal without unlinking `.lhook_enabled`, dry-run `.lhook_enabled` unlink + `ENOENT` tolerance + non-`ENOENT` directory failure, invalid args exit `2`, and source scan forbidding `reboot(` / `kill(`.
   - Wrapper syntax/permissions/runtime forwarding tests (`L8RebootWrapperTests`).
   - `resolve_ldid()` Intel Mac `OSError` fallback test (`test_resolve_ldid_falls_back_on_oserror`).
   - iOS SDK cross-compile + per-slice (`arm64` + `arm64e`) Mach-O/entitlement/import verification in a temp staging directory (never leaving `device/reboot/l8reboot` in the git tree), asserting `_reboot3` present and `_reboot`/`_kill` absent (`L8RebootIOSSDKBuildTests`).
   - Wire `python3 Tests/l8reboot-tests.py` into `Makefile` `integration:` target.

### Verification
- `python3 Tests/l8reboot-tests.py` passes (`12` tests, `0` failures) with clean `git status`.

---

## Task 2: Provisioning (`fetch_payloads.sh`, `sshrd_provision.sh`) and Finalize (`finalize.sh`) Integration + Structural Tests

### Files
- `device/fetch_payloads.sh` (modified)
- `device/sshrd_provision.sh` (modified)
- `device/finalize.sh` (modified)
- `.gitignore` (modified — ignores `device/reboot/l8reboot`)
- `Tests/l8reboot-provision-assert.sh` (created)
- `Makefile` (updated `integration:` target)

### Requirements
1. **`device/fetch_payloads.sh`:**
   - Add `l8reboot` build step inside `if wants helpers;` right beside `l8boot`: invokes `cd reboot && ./build.sh` to build `reboot/l8reboot`, verifies it exists, has `flags=0x2(adhoc)`, passes `codesign -v`, and includes `reboot/l8reboot` in the output summary.
   - Note for `22H390` (`iPhone11,6` / `d331pap`): `fetch_payloads.sh` already uses `--reclaim-metadata` on `launchdhook/patch_launchd.py` because `22H390` `/sbin/launchd` (`e2323c09…`) has 16 bytes of load-command slack (dropping `LC_FUNCTION_STARTS` and `LC_DATA_IN_CODE`), followed by `resign_pagehashes.py`, `verify_diff.py`, and `codesign -v`.
2. **`device/sshrd_provision.sh`:**
   - Require `reboot/l8reboot` alongside `boothelper/l8boot`.
   - Install `/mnt1/usr/local/bin/l8reboot` atomically via `.usbl8r-new`, host readback SHA-256 + `codesign -v`, `chown 0:0`, `chmod 0755`, `mv -f`, and post-move readback verification.
   - Write the 64-lowercase-hex SHA-256 of `reboot/l8reboot` to `/mnt2/root/.liter8/l8reboot.sha256` (`mkdir -p /mnt2/root/.liter8 && chmod 0700 /mnt2/root/.liter8`, `.usbl8r-new` staging + `chown 0:0` + `chmod 0600` + `mv -f`, verified by readback).
   - In `verify` (`--check`), read back `/mnt1/usr/local/bin/l8reboot` (SHA-256 + `codesign -v` + UID `0`/mode `0755`) and `/mnt2/root/.liter8/l8reboot.sha256` (exact SHA-256 match, mode `-rw-------`, UID `0`), reporting via `note "l8reboot System"` and `note "l8reboot pin"` so any mismatch fails closed.
   - Note for `22H390` (`d331pap`): `sshrd_provision.sh` verifies the Swift-exported `22H390` guards (`LAUNCHD_SHA` `e2323c09…`, `LAUNCHD_CACHE_SHA` `e1a88838…`, `LAUNCHD_CACHE_DAEMONS` `628` + `3` injected jobs, `SETUP_METHODS` `58`) and passes `--reclaim-metadata` in `--check` launchd verification.
3. **`device/finalize.sh`:**
   - Compute pinned SHA-256 of bundled `reboot/l8reboot-wrapper.sh`.
   - In normal run: install `reboot/l8reboot-wrapper.sh` atomically to `/var/jb/usr/bin/l8reboot` (`chown 0:0`, `chmod 0755`) and verify readback SHA-256.
   - In `--check`: verify `/var/jb/usr/bin/l8reboot` exists, is a non-symlink regular file in a non-symlink directory, UID `0`, mode `0755` (`-rwxr-xr-x`), and matches bundled `reboot/l8reboot-wrapper.sh` SHA-256 (setting `FINALIZE_INCOMPLETE=1` on mismatch/absence).
4. **`Tests/l8reboot-provision-assert.sh` & `Makefile`:**
   - Executable bash test explicitly labeled as **source-level structural evidence only (not hardware verification)** asserting:
     - `sh -n` syntax on `device/fetch_payloads.sh`, `device/sshrd_provision.sh`, `device/reboot/build.sh`, `device/reboot/l8reboot-wrapper.sh`, plus `#!/bin/zsh` header and `zsh -n` syntax on `device/finalize.sh`.
     - `.gitignore` ignores `device/reboot/l8reboot`.
     - Section-scoped structural checks for `fetch_payloads.sh` (`helpers` section + summary), `sshrd_provision.sh` (`jbtools` + `verify`), and `finalize.sh` (`userspace reboot wrapper` section).
   - Wire `bash Tests/l8reboot-provision-assert.sh` into `Makefile` `integration:` target.

### Verification
- `bash Tests/l8reboot-provision-assert.sh` passes (`43/43`, source-level structural).
- `python3 Tests/provision-guards-tests.py` passes (`18/18` when PyUSB/runtime deps are available; otherwise fails at import if `make setup` venv is absent — note exact result).

---

## Task 3: Swift CLI `liter8 fw userspace-reboot` Wiring, `22H390` `d331pap` Gating, and Integration Tests

### Files
- `Sources/Liter8CLI/FirmwareCommands.swift` (modified)
- `Sources/Liter8CLI/FirmwareScriptRunner.swift` (modified)
- `Tests/cli_assert.sh` (modified)
- `Tests/fw-workflow-integration.sh` (modified to test `fw userspace-reboot` dispatch + `22H390` `d331pap` / `d331ap` `--board` & `--experimental` gating)
- *(Note: `Sources/Liter8CLI/FirmwareWorkflowRunner.swift` already handles all prepared actions generically in `runPreparedAction` — enforcing `--board`, `.experimental`, and omitting `LITER8_LAUNCHD_*` for non-rootfs actions — so no code change to `FirmwareWorkflowRunner.swift` is required.)*

### Requirements
1. **`Sources/Liter8CLI/FirmwareCommands.swift`:**
   - Register `UserspaceReboot.self` in `Firmware.configuration.subcommands` (`commandName: "userspace-reboot"`).
   - `abstract`: `"Semi-tethered userspace reboot over normal-boot SSH (hardware-unverified)."`
   - `discussion`: explicitly states `(hardware-unverified)` and `"A full reboot (power-off, battery drain, panic, or DFU) drops the patched kernel and requires fw boot from pwn DFU (stock cold-boot behavior is unverified)."`
   - Use `FirmwareCommonOptions` (`--work-dir`, `--board`, `--experimental`), `FirmwarePreparedOptions` (`--python`, `--resource-dir`), and `CheckOnlyOption` (`--check`).
   - Call `runPreparedFirmwareAction("userspace-reboot", common: common, prepared: prepared, environment: check.environment)`.
2. **`Sources/Liter8CLI/FirmwareWorkflowRunner.swift` (existing generic gate):**
   - `runPreparedAction` revalidates `BuildManifest.plist` on disk, rejects multi-board `22H390` IPSWs (`d331ap` + `d331pap`) without `--board`, rejects unknown `--board`, rejects `.experimental` `iphone11,6-d331pap-22H390` without `--experimental`, exports `LITER8_EXPERIMENTAL_WORKFLOW=1`, and does NOT export `LITER8_LAUNCHD_*` / `LITER8_SETUP_METHODS`.
3. **`Sources/Liter8CLI/FirmwareScriptRunner.swift`:**
   - Map `"userspace-reboot": "device_userspace_reboot.py"` in `scripts`.
4. **`Tests/cli_assert.sh`:**
   - Assert `fw --help` and `fw -h` list `userspace-reboot`.
   - Assert `fw userspace-reboot --help` names `--check` and explains `fw boot`.
   - Assert `fw actions` lists `userspace-reboot`.
   - Assert `fw userspace-reboot --check --help` parses cleanly and `--ticket` / `--serial` / `--fresh-ticket` / `--rootfs` fail at parse time (`Unknown option`).
5. **`Tests/fw-workflow-integration.sh` (`d331pap` / `22H390` coverage):**
   - Assert `fw userspace-reboot` and `fw userspace-reboot --check` dispatch cleanly to `device_userspace_reboot.py` with `LITER8_FW_ACTION=userspace-reboot`, `LITER8_CHECK_ONLY` (`None` vs `"1"`), `LITER8_FRESH_TICKET=0`, scrubbed `LITER8_AP_TICKET`, and absent `LITER8_LAUNCHD_*` variables.
   - Add synthetic `22H390` multi-board (`d331ap` + `d331pap`, `iPhone11,4`/`iPhone11,6`, `ApChipID: 0x8020`, `ApBoardID: 0x0A` / `0x1A`) IPSW tests verifying:
     - `fw userspace-reboot` refuses ambiguous `22H390` without `--board` and refuses `.experimental` `iphone11,6-d331pap-22H390` without `--experimental` (before Python runs).
     - `fw userspace-reboot --board d331pap --experimental [--check]` succeeds and writes `context.json` matching `iphone11,6-d331pap-22H390` (`deviceClass: "d331pap"`, `boardID: 26`, `chipID: 0x8020`, `build: "22H390"`, `preservesIM4PCompression: true`, `normalBootUsesStaticTrustCache: true`, `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`).

### Verification
- `swift build` exits `0`.
- `make test` exits `0` (`Liter8CoreTests.xctest` + Swift Testing suites, including existing `IPSWManifestTests`, `FirmwareWorkflowContextTests`, and `FirmwareProfileTests` assertions on `iphone11,6-d331pap-22H390`).
- `zsh Tests/cli_assert.sh .build/debug/liter8` exits `0`.
- `bash Tests/fw-workflow-integration.sh` exits `0`.

---

## Task 4: Python Orchestration `scripts/device_userspace_reboot.py` and Mocked-SSH Tests

### Files
- `scripts/device_userspace_reboot.py` (created + hardened)
- `Tests/userspace-reboot-tests.py` (created + expanded; standalone runnable without PyUSB)
- `Tests/python-workflow-tests.py` (modified to import `UserspaceRebootTests`)

### Requirements
1. **`scripts/device_userspace_reboot.py`:**
   - Device-agnostic (`Context.load()`, checks `LITER8_FW_ACTION == "userspace-reboot"`, reads `check_only = (os.environ.get("LITER8_CHECK_ONLY") == "1")`). Contains zero offsets or device-class branches.
   - SSH transport: uses `LITER8_SSH_HOST` (default `localhost`), `LITER8_SSH_PORT` (default `2222`), `askpass-sshpass` from `context.resources / "device/askpass-sshpass"`, `-o StrictHostKeyChecking=no`, `-o UserKnownHostsFile=/dev/null`, `-o LogLevel=ERROR`, `-o ConnectTimeout=5`, `-o HostKeyAlgorithms=+ecdsa-sha2-nistp521`, `-o Ciphers=+aes128-ctr`.
   - `_find_iproxy()` searches `PATH` then `liter8_workflow.HOMEBREW_BINARY_DIRECTORIES`; automatically starts `iproxy 2222:22` if probing default `localhost:2222` fails (`exit 0` probe), sleeps `2.0s`, restarts owned `iproxy` if it dies during reboot teardown, and always terminates/waits in `_stop_iproxy()` inside `finally` (ignoring `TimeoutExpired`/`OSError` after `kill()`).
   - Refuses SSHRD: runs `/sbin/mount` and fails closed if output contains `md0 on /`.
   - Preflight checks (both `--check` and normal mode):
     1. `/usr/local/bin/l8reboot` exists and is executable (`test -x`).
     2. Reads `/private/var/root/.liter8/l8reboot.sha256` (non-symlink regular readable file, single 64-lowercase-hex line) and compares against live SHA-256 of `/usr/local/bin/l8reboot` read back over SSH via Python `hashlib.sha256` (never trusting device `shasum`).
     3. `/var/jb/usr/bin/l8reboot` exists and is executable (`test -x`).
     4. `/usr/local/bin/l8reboot status` exits `0` and first non-empty line is `JAILBROKEN` (scrubbing `_DROPBEAR_PASSWORD` via `_scrub_secret` in all error messages).
   - In `--check` mode: prints readiness summary + explicit note (`--check verifies userspace-reboot readiness only and does NOT prove hardware reboot3 execution`) and exits `0`.
   - In normal mode:
     1. Records pre-reboot count of `=== jbboot start ===` lines in `/var/mobile/jbboot.log` and whether `/var/jb/.lhook_autoenable` exists.
     2. Executes `/usr/local/bin/l8reboot` over SSH, tolerating `returncode in (0, 255)` or `_SshTimeoutError` during teardown while failing closed immediately without polling on explicit refusal exit codes.
     3. Unified `deadline`-bounded polling loop (`poll_interval=5.0`, `timeout=600.0`, injectable `sleep_fn`/`monotonic_fn` for deterministic tests):
        - Checks `/sbin/mount` (immediate `WorkflowError` on `md0 on /`; retries transient exit/timeout).
        - Checks `/usr/local/bin/l8reboot status` (immediate `WorkflowError` on exit `1` + `NOT_JAILBROKEN`; retries transient exit/timeout).
        - Reads `/var/mobile/jbboot.log` and requires `post_jbboot_count > pre_jbboot_count` (retries until `deadline`, surfacing exact `last_reason` on timeout).
        - Runs `/bin/ps aux` and requires `pfwatch` running (retries until `deadline`, surfacing `last_reason` on timeout).
     4. Reports `l8reboot status`, incremented `jbboot.log` count, `pfwatch` running, and `/var/jb/.lhook_autoenable` presence/absence.
2. **`Tests/userspace-reboot-tests.py` and `Tests/python-workflow-tests.py`:**
   - AST test asserting neither `device_userspace_reboot.py` nor `Tests/userspace-reboot-tests.py` imports `usb` or `restore_cfw`.
   - Mocked-SSH/subprocess suite (`32` tests) covering: `--check` report-only, action guard, missing/non-executable `askpass`, SSHRD refusal, `NOT_JAILBROKEN` / malformed status refusal, SHA-256 mismatch / empty / missing / malformed pin refusal, missing binary/wrapper refusal, immediate refusal on trigger exit `1`, disconnect (`255`) + clean (`0`) + trigger-timeout recovery, stale `jbboot.log` / staggered `pfwatch` / transient teardown error polling, timeout reason reporting, immediate fail-closed on post-reboot `NOT_JAILBROKEN` / `md0 on /`, `iproxy` discovery (`_find_iproxy`), restart, `KeyboardInterrupt`/preflight cleanup (`_stop_iproxy`), secret redaction, and `ssh_runner` injection.

### Verification
- `python3 Tests/userspace-reboot-tests.py` exits `0` (`32/32` passed).

---

## Task 5: Documentation Updates and Operator-Only Runbook (`iPhone11,6` / `d331pap` / `22H390`)

### Files
- `README.md` (modified)
- `device/README.md` (modified)
- `CODEBASE_GUIDE.md` (modified)
- `docs/BACKLOG.md` (modified)
- `docs/runs/UNTETHERED_RUNBOOK.md` (created + retargeted)

### Requirements
1. **`README.md`:**
   - Keep `boot-semi--tethered-orange` badge and `(hardware-unverified)` qualification.
   - State plainly: userspace reboots (`l8reboot` on device, or `liter8 fw userspace-reboot --board d331pap --experimental` on `22H390`) are **semi-tethered (hardware-unverified)** and keep the patched kernel without the Mac or RP2350, whereas a **full reboot** (power-off, battery drain, kernel panic, DFU) drops the patched kernel and requires `fw boot` from pwn DFU with the Mac + RP2350 (stock cold-boot behavior is unverified).
   - Keep support status honest: `iPhone11,6` (`d331pap`, `22H390`) is `.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed (requires `--board d331pap --experimental`), while `iPhone12,1` (`n104ap`, iOS 27) status reflects its own validated builds (*measured on n104, UNVERIFIED on d331*).
   - Link [`docs/runs/UNTETHERED_RUNBOOK.md`](../runs/UNTETHERED_RUNBOOK.md) under Docs.
2. **`device/README.md`:**
   - Document `/usr/local/bin/l8reboot` (`reboot/`), `/private/var/root/.liter8/l8reboot.sha256`, `/var/jb/usr/bin/l8reboot` installed by `fw finalize`, and `liter8 fw userspace-reboot [--board d331pap --experimental] [--check]`, explicitly noting `(hardware-unverified)` and `22H390` specifics (PPL + `StaticTrustCache`, no SPTM/TXM/PMP, `--reclaim-metadata` launchd shape).
3. **`CODEBASE_GUIDE.md`:**
   - Document `device/reboot/` and `fw userspace-reboot [--check]` (`--board d331pap --experimental` on `22H390`), noting `iphone11,6-d331pap-22H390` is `.experimental` (restore and boot maintainer-reported) and the userspace-reboot path is `(hardware-unverified)`.
4. **`docs/BACKLOG.md`:**
   - Add entry for an on-device launcher app icon for `l8reboot` (explicit non-goal of the current semi-tethered userspace-reboot work, referencing `docs/runs/UNTETHERED_RUNBOOK.md`).
5. **`docs/runs/UNTETHERED_RUNBOOK.md`:**
   - Clearly marked **OPERATOR-ONLY — no agent runs this**.
   - Target: **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 T8020, `0x8020`, `BDID 0x1A`) on iOS 18.7.12 (`22H390`)**, cross-linked to [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`](../runs/IPHONE11_6_22H390_RUNBOOK.md). Explicitly states the validation status: `.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed.
   - Exact operator commands in order, all carrying `--board d331pap --experimental` (`fw prepare-rootfs`, `fw provision --check`, `fw unmount-rootfs`, `fw boot`, `fw finalize --check`, `fw userspace-reboot --check`, `fw userspace-reboot`, plus device-only `sudo /var/jb/usr/bin/l8reboot` and any-computer SSH `/usr/local/bin/l8reboot`).
   - **"What still needs the Mac + RP2350"** section: explains A12 T8020 / `22H390` keeps `xnu-11417`, PPL patches (`kernel-ppl-trust-cache`, `kernel-ppl-restricted-entitlements`), `StaticTrustCache`, and kernel personas in RAM (**no SPTM/TXM/PMP**, **no `kernel-codesign-invalid`** relaxation in `boot-jit`, `preservesIM4PCompression: true`), while full cold reboot, power loss, panic, DFU, restore/update, and recovery from a hung userspace reboot still require `fw boot --board d331pap --experimental`. Explicitly labels E07 `launchctl reboot userspace` black-screen/USB-dead (`docs/aks-research/E07-passcode-milestone-recon.md:171-173`) and TXM `boot-permissive` on A13 as `"measured on n104, UNVERIFIED on d331"`.
   - Numbered **Hardware-unverified** list with the **smallest discriminating on-device test** for each on `iPhone11,6` (`d331pap`, `22H390`):
     1. `reboot3(RB2_USERREBOOT)` acceptance on iOS 18.7.12 (`22H390`) `--reclaim-metadata`-patched `/sbin/launchd` for ad-hoc System binary `/usr/local/bin/l8reboot` (`com.apple.private.xpc.launchd.userspace-reboot` + `platform-application`).
     2. `com.jbboot` launchd-cache job re-running after PID 1 re-exec on `22H390`.
     3. `lhook` injection re-establishing safely after `.lhook_enabled` unlink + `l8boot` 20s SpringBoard settle (explicitly noting `22H390` `boot-jit` has no `kernel-codesign-invalid`, so tweaks rewriting signed code pages are expected to fault with `CODESIGNING / Invalid page`).
     4. Dropbear launchd job returning and accepting SSH on port 22 (and `com.jbboot` / `pfwatch` timing).
     5. Kernel persona 99 surviving and `personaalloc` tolerating pre-existing persona 99 inside `jbboot.sh`.
     6. Provisioned userland shims (`l8pair`, `l8wifi`, `l8coreauth`, `l8remotepairing`, `sbextissue`, `pfwatch`, `ddiwatch`) remaining healthy when `xnu-11417` is not fresh *(note: normal-boot behavior of these shims was measured on n104, UNVERIFIED on d331)*.
     7. SpringBoard / Setup (`58` Setup controllers on `22H390`), Summit display-init (both `d331pap` display plans are empty in iBoot `11881.140.96`, so panel may remain dark even on a working boot), and USB staying alive (E07 black-screen/USB-dead was *measured on n104, UNVERIFIED on d331*).
     8. Sealed System launchd cache verification (`e1a88838…` `launchdCacheSHA256`, `e2323c09…` `launchdSHA256`, `628` daemons on `22H390`) remaining undisturbed.
     9. Stock-boot behavior after a full cold reboot with Liter8 provisioning on disk (strictly **UNVERIFIED** on `d331pap` and `n104ap`).

### Verification
- Confirm all internal markdown links resolve, no sensitive data, no overclaiming of hardware verification or stock cold-boot behavior, and all `n104`/iOS 27 contrast points are explicitly labeled `"measured on n104, UNVERIFIED on d331"`.
