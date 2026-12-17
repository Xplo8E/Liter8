# Semi-Tethered On-Device Userspace Reboot Design

- **Date:** 2026-12-17
- **Branch:** `t3/014e354a`
- **Merge-base SHA:** `99ad7b40713dd314b6f87f6bc3f43b52e6b76ade`
- **Research inputs:**
  - [`docs/research/UNTETHERED_BOOTCHAIN.md`](../../research/UNTETHERED_BOOTCHAIN.md)
  - [`docs/research/UNTETHERED_NVRAM_AND_ONDISK.md`](../../research/UNTETHERED_NVRAM_AND_ONDISK.md)
  - [`docs/research/UNTETHERED_TSS_ONDEVICE.md`](../../research/UNTETHERED_TSS_ONDEVICE.md)
  - [`docs/research/UNTETHERED_USERSPACE_REBOOT.md`](../../research/UNTETHERED_USERSPACE_REBOOT.md)
  - [`docs/research/UNTETHERED_ARTIFACTS_INVENTORY.md`](../../research/UNTETHERED_ARTIFACTS_INVENTORY.md)

---

## 1. Intent and the Why

Today, every reboot of a Liter8-provisioned iPhone 11 (`iPhone12,1`, `n104ap`) requires a Mac and an RP2350 running `usbliter8` to re-enter pwn DFU and stream a patched `iBSS.raw` followed by ticket-signed `iBEC`, coprocessor firmware, `TXM`, `DeviceTree`, `SEP`, and `Kernelcache` (`fw boot`).

The operator's goal is to reboot a Liter8-provisioned device **from the device itself** and land back in a jailbroken iOS session without needing the RP2350 or Mac on every reboot.

Five primary-source research notes establish the hard hardware boundary on production A13 (`iPhone12,1`) iOS 27-era devices:

1. **No public full-reboot untether exists for A13 iOS 27.** SecureROM/LLB/iBoot enforce Image4 certificate-chain and manifest digest verification on all on-disk flash/Preboot images; `usbliter8` executes only in volatile SRAM via RP2350 PIO USB host transfers (`UNTETHERED_BOOTCHAIN.md`, `UNTETHERED_NVRAM_AND_ONDISK.md`, `UNTETHERED_ARTIFACTS_INVENTORY.md`).
2. **On-device TSS signing cannot bypass SecureBoot.** Even though an unsandboxed iOS process with network access can query `gs.apple.com/TSS/controller?action=2`, Apple only signs unmodified `BuildManifest.plist` digests; stock iBoot rejects patched payloads (`UNTETHERED_TSS_ONDEVICE.md`).
3. **A userspace reboot (`reboot3(RB2_USERREBOOT)`) keeps the patched kernel, permissive TXM, trustcaches, and kernel personas in memory** while restarting PID 1 (`/sbin/launchd`) and all userspace daemons (`UNTETHERED_USERSPACE_REBOOT.md`).

The honest, evidence-backed form of the operator's goal for this codebase is therefore **semi-tethered via userspace reboot**: an on-device helper (`/usr/local/bin/l8reboot`, plus a rootless wrapper at `/var/jb/usr/bin/l8reboot`) and a host-side orchestration command (`liter8 fw userspace-reboot [--check]`) that restart userspace cleanly while preserving the active tethered jailbreak, without overclaiming full-reboot untethering.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Provide a native, universal (`arm64`+`arm64e`), ad-hoc-signed System-volume helper `/usr/local/bin/l8reboot` that:
  - Reports whether the current boot is running Liter8's patched kernel (`l8reboot status`).
  - Fails closed if invoked without root or outside a Liter8-patched kernel.
  - Clears `/var/jb/.lhook_enabled` before triggering `reboot3(RB2_USERREBOOT)` so `lhook` does not fire prematurely during PID 1 re-exec (since `kern.bootsessionuuid` does not change across userspace reboots).
- Install and verify `/usr/local/bin/l8reboot` (plus its root-only pinned SHA-256 record `/private/var/root/.liter8/l8reboot.sha256`) during `fw provision` and `fw provision --check`.
- Install and verify a rootless wrapper at `/var/jb/usr/bin/l8reboot` during `fw finalize` and `fw finalize --check`, so an operator can trigger a userspace reboot directly from an on-device terminal app (`sudo /var/jb/usr/bin/l8reboot`) with no Mac attached, or over SSH from any computer.
- Provide `liter8 fw userspace-reboot [--check]` over normal-boot SSH to verify device state, trigger `l8reboot`, wait for Dropbear to return, and verify that `com.jbboot` ran again and the jailbreak is active.
- Update `README.md`, `device/README.md`, `CODEBASE_GUIDE.md`, `docs/BACKLOG.md`, and add an operator-only runbook (`docs/runs/UNTETHERED_RUNBOOK.md`) with an explicit hardware-unverified list.
- Cover all host-testable layers with automated tests (host Mach-O/signature build test, Swift CLI tests, Python workflow mocked-SSH tests, and source-level provisioning guard assertions).

### Non-Goals
- **Full-reboot untether:** A full cold reboot, battery drain, power-off, forced DFU, or software update reloads Apple's stock kernel and TXM from Preboot and still requires the Mac + RP2350 (`fw boot`).
- **On-device launcher app icon:** No iOS `.app` bundle or SpringBoard icon is built in this change (recorded in `docs/BACKLOG.md`). The on-device trigger is `/var/jb/usr/bin/l8reboot` invoked via `sudo` in a terminal app (or over SSH).
- **On-device TSS or NVRAM nonce management:** Out of scope; proven insufficient for booting patched images on stock iBoot.
- **Stock-boot guarantee:** Whether a Liter8-provisioned device can cleanly boot stock iOS after a full reboot (with System-volume modifications and `launchd.plist` overrides on disk) is **UNVERIFIED** on hardware and is not claimed or guaranteed here.

### Anti-Goals
- Never call `reboot(2)` or `kill(1, SIGTERM)` from `l8reboot` (those trigger a full hardware reboot or kernel panic, losing the patched kernel).
- Never make userspace reboot default-on or automatic in any existing `fw` command.
- Never weaken existing `fw provision`, `fw finalize`, or `lhook` fail-closed guards.
- Never claim hardware verification without an operator device run; E07 (`docs/aks-research/E07-passcode-milestone-recon.md:171-173`) previously observed a black-screen/USB-dead state after `launchctl reboot userspace`, so hardware behavior remains strictly **UNVERIFIED**.

---

## 3. Approaches Considered

| Approach | Description | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A. Boot-chain untether / on-device BootROM re-trigger** | Persist patched iBSS/iBEC/kernelcache on Preboot or re-trigger DFU/usbliter8 from iOS. | Impossible on production A13 iOS 27 with public primitives: SecureROM/LLB/iBoot verify Image4 chains against Apple's root CA, and `usbliter8` requires external RP2350 PIO USB host transfers (`UNTETHERED_BOOTCHAIN.md`, `UNTETHERED_NVRAM_AND_ONDISK.md`). | **Ruled out** |
| **B. `ldrestart`-style daemon stop** | Stop running launchd jobs via XPC (`ROUTINE_STOP`) without re-execing PID 1. | Leaves PID 1, `usrctl_full()`, IOKit driver state, and stale launchd job state un-reset (`UNTETHERED_USERSPACE_REBOOT.md` §3.1). Does not reload `/System/Library/xpc/launchd.plist`. | **Rejected** |
| **C. Semi-tethered userspace reboot (`reboot3(RB2_USERREBOOT)`)** | Native System binary `/usr/local/bin/l8reboot` + `/var/jb/usr/bin/l8reboot` wrapper + `liter8 fw userspace-reboot [--check]`. | Preserves patched kernel, permissive TXM, trustcaches, and persona 99 across a full userspace restart (`POSIX_SPAWN_SETEXEC` of `/sbin/launchd` + `usrctl(0)`). Requires Mac + RP2350 only on full/cold reboot. Hardware behavior on iOS 27 A13 is unverified and must be validated by the operator. | **Picked** |

---

## 4. What a Userspace Reboot Keeps vs. Does Not Survive

### What a Userspace Reboot Keeps
- **In-memory patched XNU kernel** (including `/PATCHED_ARM64_<PLATFORM>` version string, AMFI/sandbox/persona/SEP/exception-port/optional-tfp0 patches).
- **Permissive TXM** (`boot-permissive` policy flags and debug-mapping approval) and **loaded trustcaches** (`RestoreTrustCache` / `StaticTrustCache`).
- **Kernel personas** (e.g., `persona 99` allocated by `personaalloc`, which lives in XNU's global persona list and is not cleared by `usrctl_full()`).
- **Boot-session UUID (`kern.bootsessionuuid`)** — stays identical because `IOPMrootDomain::start()` sets it once per cold boot.
- **Persistent System/Data files** (`/usr/local/bin/*`, `/usr/lib/lhook`, `/System/Library/xpc/launchd.plist`, `/var/jb/*`, `/var/jb/.lhook_autoenable`).

### What a Userspace Reboot Does Not Survive
- **All running userspace processes** (including SpringBoard, Dropbear SSH sessions, `pfwatch`, `ddiwatch`, and PID 1's prior address space — `/sbin/launchd` re-execs via `POSIX_SPAWN_SETEXEC`).
- **IOKit drivers torn down by `kern.willuserspacereboot`** and kernel caches purged by `usrctl_full()` (POSIX shm/sem caches, ATM, identity resolver).
- **Volatile per-session `lhook` enable file** (`/var/jb/.lhook_enabled`), which `l8reboot` explicitly removes before `reboot3` so `lhook` stays off during early PID 1 re-exec and is re-enabled by `l8boot` only after SpringBoard settles.

### What Still Needs the Mac + RP2350
- **Full reboot** (holding power / `reboot(2)` / Settings shutdown / kernel panic / watchdog hardware reset).
- **Battery drain or power loss.**
- **Forced DFU / recovery mode / iOS restore or update.**
- **Recovery from a hung userspace reboot** (as observed in E07 when `launchctl reboot userspace` left the screen black and USB dead).

---

## 5. Orchestrator Design Calls (Rulings)

Every call below is recorded as an orchestrator decision (with rationale and cost if wrong):

1. **Exact `reboot3` prototype and flag (`RB2_USERREBOOT`):**
   - *Call:* Declare `extern int reboot3(uint64_t flags, ...);` and `#define RB2_USERREBOOT 0x2000000000000000ULL`, calling `reboot3(RB2_USERREBOOT)`. Never call `reboot()` or `kill(1, SIGTERM)`.
   - *Why:* Primary sources (`ProcursusTeam/launchctl`, `opa334/Dopamine`, `palera1n/jbinit`, `apple/security-pcc`, `system_cmds/reboot.c`) prove `reboot3` is a userspace `libxpc`/`libSystem` function taking `RB2_USERREBOOT` (`1ULL << 61`), not a kernel syscall and not `RB2_USEROUTFIN`.
   - *Cost if wrong:* If iOS 27 `libSystem.B.dylib` drops or renames `_reboot3`, link or runtime resolution fails closed; easily adjusted if a different symbol is needed.

2. **Minimal entitlements on `l8reboot` (`device/reboot/l8reboot.entitlements`):**
   - *Call:* Sign `l8reboot` ad-hoc with `-Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc` granting `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`), modeled on `device/ddiwatch/ddiwatch.entitlements`. Explicitly forbid `get-task-allow` and `task_for_pid-allow`.
   - *Why:* Primary sources (`Procursus/build_misc/entitlements/launchctl.xml:33-50`, `Dopamine/BaseBin/launchdhook/src/daemon_hook.m:62-72`, `palera1n/jbinit/src/payload/jailbreakd/reboot3.c:47-69`) prove `launchd` enforces `com.apple.private.xpc.launchd.userspace-reboot` (and platform-binary status) on `reboot3(RB2_USERREBOOT)`. Shipping zero entitlements would predictably fail with `EPERM`.
   - *Cost if wrong:* Changing entitlements is a 2-line edit in `device/reboot/l8reboot.entitlements` + `build.sh`.

3. **Pre-reboot `/var/jb/.lhook_enabled` cleanup:**
   - *Call:* Before calling `reboot3(RB2_USERREBOOT)`, `l8reboot` unlinks `LHOOK_ENABLE_PATH` (`/var/jb/.lhook_enabled`, configurable via macro for host tests), ignoring `ENOENT` and failing closed on unexpected unlink errors.
   - *Why:* `UNTETHERED_USERSPACE_REBOOT.md` proved `kern.bootsessionuuid` does NOT change across userspace reboots. Leaving `/var/jb/.lhook_enabled` in place causes `lhook` to inject into early launchd children during PID 1 re-exec, violating `device/launchdhook/SESSION_GUARD.md`. Clearing it lets `com.jbboot` -> `l8boot` safely re-enable injection 20s after SpringBoard settles when `/var/jb/.lhook_autoenable` is present.
   - *Cost if wrong:* Minimal — if injection was manually enabled without `.lhook_autoenable`, the user must run `lhookctl enable` again after userspace reboot, which is the safer fail-closed default.

4. **Jailbroken-boot proof in `l8reboot status`:**
   - *Call:* `l8reboot status` inspects `uname(&u)` (`u.version`) for the substring `"/PATCHED_ARM64_"` (patched into every Liter8 normal/restore kernelcache by `Sources/Liter8Core/Resolvers/Kernel/KernelIdentityResolver.swift:3-60`). It prints `JAILBROKEN` (exit 0) when present, and `NOT_JAILBROKEN` (exit 1) otherwise, along with a concise diagnostic line (`kernel=...`, `euid=...`, `lhook_session=...`). Running `l8reboot` with no arguments requires `geteuid() == 0` AND `"/PATCHED_ARM64_"` in `uname.version`, refusing otherwise.
   - *Why:* Unlike an on-disk marker, `utsname.version` comes directly from the running kernel in RAM and cannot be spoofed by stale Data-volume files after a stock boot.
   - *Cost if wrong:* If a future Liter8 kernel profile omits `KernelIdentityResolver`, `l8reboot` will fail closed instead of blindly calling `reboot3` — easy to extend if needed.

5. **Plain rootless shell wrapper instead of `.deb`:**
   - *Call:* Ship `device/reboot/l8reboot-wrapper.sh` (POSIX `#!/bin/sh`, `exec /usr/local/bin/l8reboot "$@"`, failing closed with a clear message if `/usr/local/bin/l8reboot` is missing) installed directly to `/var/jb/usr/bin/l8reboot` (mode `0755`, root-owned) by `device/finalize.sh` and verified by `device/finalize.sh --check` (hash-pinned against the local source file). Do **not** introduce `dpkg-deb` package building.
   - *Why:* `UNTETHERED_ARTIFACTS_INVENTORY.md` §3.1 confirmed Liter8 has zero `dpkg-deb` usage anywhere in `device/` or `scripts/`. A plain hash-verified wrapper installed by `fw finalize` is the smallest correct form, matches `tweaksign` in `finalize.sh`, and works identically under Procursus `sudo /var/jb/usr/bin/l8reboot` (`libiosexec` redirects `#!/bin/sh` -> `/var/jb/bin/sh`).
   - *Cost if wrong:* Wrapping the script in a `.deb` later is purely additive and non-breaking.

6. **Pinned hash state file for `l8reboot`:**
   - *Call:* `device/sshrd_provision.sh` installs `/mnt1/usr/local/bin/l8reboot` via the standard atomic `.usbl8r-new` + host readback SHA-256 + `codesign -v` pattern, and writes its 64-hex SHA-256 digest to `/mnt2/root/.liter8/l8reboot.sha256` (directory `0700`, file `0600`, root-owned — runtime path `/private/var/root/.liter8/l8reboot.sha256`). `fw provision --check` verifies both the System binary and the state file.
   - *Why:* Gives `fw userspace-reboot [--check]` a tamper-evident on-device pin to compare against `/usr/local/bin/l8reboot`'s live SHA-256 over normal-boot SSH without needing SSHRD or the host build directory.
   - *Cost if wrong:* None; strictly additive.

7. **Host CLI `liter8 fw userspace-reboot [--check]`:**
   - *Call:* Add `UserspaceReboot` subcommand to `Sources/Liter8CLI/FirmwareCommands.swift` (`FirmwareCommonOptions`, `FirmwarePreparedOptions`, `CheckOnlyOption`), wire `"userspace-reboot"` in `FirmwareWorkflowRunner.swift` and `FirmwareScriptRunner.swift` to `scripts/device_userspace_reboot.py`.
   - *Why:* Keeps Swift in charge of firmware identity validation and option scoping, and Python in charge of SSH/`iproxy` transport, readback verification, bounded polling (5s interval, 600s max), and post-reboot `jbboot.log` + `pfwatch` + `l8reboot status` verification. Mirrors `fw finalize` / `fw setup-shell` cleanly.
   - *Cost if wrong:* Self-contained action; zero impact on any existing `fw` command.

---

## 6. Component Architecture

### 6.1 `device/reboot/`
- `l8reboot.c`:
  - `usage: l8reboot [status]` (anything else prints usage to stderr and exits `2`).
  - `status`: checks `uname()` for `"/PATCHED_ARM64_"` (overridable via `L8REBOOT_UNAME_VERSION` macro for host unit tests), checks `lhook_session_enabled()`, prints `JAILBROKEN` (exit `0`) or `NOT_JAILBROKEN` (exit `1`) plus details.
  - Default (no args):
    1. Require `geteuid() == 0` (overridable via `L8REBOOT_REQUIRE_ROOT` macro for host tests).
    2. Require patched kernel (`"/PATCHED_ARM64_"` in `uname.version`).
    3. Unlink `LHOOK_ENABLE_PATH` (`/var/jb/.lhook_enabled`); fail closed if `errno != ENOENT`.
    4. Call `reboot3(RB2_USERREBOOT)` (overridable via `L8REBOOT_DRY_RUN` macro for host tests). If `reboot3` returns non-zero, print error with `errno` and exit `1`.
- `l8reboot.entitlements`: XML plist with `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`).
- `build.sh`: Patterned on `device/boothelper/build.sh` and `device/ddiwatch/build.sh`. Universal `arm64`+`arm64e`, `-miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror`, `-I ../launchdhook`, ad-hoc `ldid -Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc`, verifies slices, `flags=0x2(adhoc)`, `codesign -v`, exact entitlements (and absence of `get-task-allow` / `task_for_pid-allow` / `__interpose`).
- `l8reboot-wrapper.sh`: POSIX `#!/bin/sh` wrapper checking `[ -x /usr/local/bin/l8reboot ]` and running `exec /usr/local/bin/l8reboot "$@"`, failing closed with a clear message if missing.

### 6.2 Provisioning and Finalize Integration
- `device/fetch_payloads.sh`: Add `l8reboot` build step (building `device/reboot/l8reboot` via `device/reboot/build.sh` and verifying it alongside `l8boot`).
- `device/sshrd_provision.sh`:
  - Install `/mnt1/usr/local/bin/l8reboot` atomically (`.usbl8r-new`, readback SHA-256 + `codesign -v`, `chmod 0755`, `mv -f`).
  - Write its SHA-256 to `/mnt2/root/.liter8/l8reboot.sha256` (`chmod 0700 /mnt2/root/.liter8`, `chmod 0600`).
  - In `--check` (`verify`), read back `/mnt1/usr/local/bin/l8reboot` and `/mnt2/root/.liter8/l8reboot.sha256` and verify SHA-256 match + `codesign -v`.
- `device/finalize.sh`:
  - Install `device/reboot/l8reboot-wrapper.sh` to `/var/jb/usr/bin/l8reboot` (`0755`, root-owned) with SHA-256 readback verification.
  - In `--check`, verify `/var/jb/usr/bin/l8reboot` exists, is `0755` root-owned, and matches the bundled wrapper SHA-256.

### 6.3 Host CLI (`liter8 fw userspace-reboot [--check]`)
- `Sources/Liter8CLI/FirmwareCommands.swift`: Add `UserspaceReboot` subcommand to `FirmwareCommand.subcommands`.
- `Sources/Liter8CLI/FirmwareWorkflowRunner.swift` & `FirmwareScriptRunner.swift`: Register `"userspace-reboot"` -> `scripts/device_userspace_reboot.py`.
- `scripts/device_userspace_reboot.py`:
  - Loads `Context.load()`, reads `LITER8_CHECK_ONLY == "1"`.
  - Manages `iproxy 2222:22` on default `localhost:2222` if SSH is not already forwarded (reusing `device/askpass-sshpass`, stopping `iproxy` in `finally`).
  - Refuses SSHRD (`mount` containing `md0 on /`).
  - Preflight checks (run in both `--check` and normal mode):
    1. `/usr/local/bin/l8reboot` exists and is executable.
    2. `/private/var/root/.liter8/l8reboot.sha256` exists and its 64-hex digest matches the live SHA-256 of `/usr/local/bin/l8reboot`.
    3. `/var/jb/usr/bin/l8reboot` exists and is executable.
    4. `/usr/local/bin/l8reboot status` exits 0 and prints `JAILBROKEN`.
  - If `--check`: report all checks + limitation note (host checks cannot prove hardware `reboot3` execution) and exit 0.
  - Without `--check`:
    1. Record pre-reboot count of `=== jbboot start ===` lines in `/var/mobile/jbboot.log` and whether `/var/jb/.lhook_autoenable` is present.
    2. Execute `/usr/local/bin/l8reboot` over SSH (treating transport disconnect during reboot as expected).
    3. Poll Dropbear SSH every 5s up to 600s until reachable and not SSHRD.
    4. Verify post-reboot: `/usr/local/bin/l8reboot status` reports `JAILBROKEN`, `/var/mobile/jbboot.log` has a strictly greater count of `=== jbboot start ===` lines, `pfwatch` is running, and report `lhook` auto-enable state.

### 6.4 Testing Strategy
- `Tests/l8reboot-tests.py`:
  1. Host-compiled behavioral tests of `l8reboot.c` (with macro-injected `L8REBOOT_UNAME_VERSION`, `L8REBOOT_REQUIRE_ROOT`, `L8REBOOT_DRY_RUN`, `LHOOK_ENABLE_PATH`): verifies `status` on patched vs stock kernel, refusal on stock kernel, refusal on non-root, unlinking `.lhook_enabled` before dry-run `reboot3`, missing `.lhook_enabled` (`ENOENT`) tolerance, and invalid-arg exit 2.
  2. When an iOS SDK is available (`LITER8_IOS_SDK` or `xcrun --sdk iphoneos --show-sdk-path`), runs `device/reboot/build.sh` and asserts universal `arm64`+`arm64e`, ad-hoc signature, identifier `com.liter8.l8reboot`, exact entitlements (`com.apple.private.xpc.launchd.userspace-reboot` + `platform-application`), no `get-task-allow`, no `task_for_pid-allow`, and no `__interpose` section. (Skips the iOS-SDK cross-compile subtest cleanly with an explicit skip message if no iPhoneOS SDK is installed on the host.)
- `Tests/python-workflow-tests.py` (and a standalone `Tests/userspace-reboot-tests.py` runnable without PyUSB so we can verify it even without `make setup`!): Mocked-SSH tests for `device_userspace_reboot.py` covering `--check` report-only, SSHRD refusal, unjailbroken refusal, SHA-256 mismatch refusal, missing wrapper refusal, and full mocked reboot + Dropbear poll + fresh `jbboot.log` verification.
- `Tests/cli_assert.sh`: Assert `fw --help` lists `userspace-reboot`, `fw userspace-reboot --help` names `--check`, negative option isolation, plus source-level structural assertions that `sshrd_provision.sh` and `finalize.sh` contain the `l8reboot` install + hash-pin + readback checks.
- Swift unit tests (`Tests/Liter8CoreTests/`): Verify `FirmwareScriptRunner` maps `"userspace-reboot"` to `scripts/device_userspace_reboot.py` (if tested there).

---

## 7. Left to the Builder

- Exact C helper function decomposition inside `device/reboot/l8reboot.c` and Python helper decomposition inside `scripts/device_userspace_reboot.py`.
- Exact wording of CLI help strings and progress log lines (while keeping secrets/nonces/credentials out of all logs).
- Exact test case naming beyond the required behaviors above.
