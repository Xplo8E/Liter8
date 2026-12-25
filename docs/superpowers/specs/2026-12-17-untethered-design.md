# Semi-Tethered On-Device Userspace Reboot Design

- **Date:** 2026-12-17
- **Branch:** `t3/014e354a`
- **Merge-base SHA:** `99ad7b40713dd314b6f87f6bc3f43b52e6b76ade`
- **Target hardware & firmware:** **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 T8020, `chipID 0x8020`, `boardID 0x1A`) on iOS 18.7.12 (`22H390`)**, kernel `xnu-11417.140.69.706.66~1` (`RELEASE_ARM64_T8020`), iBoot `11881.140.96` (`iBoot-11881.140.96.700.4`)
- **Validation status:** `.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed (`iphone11,6-d331pap-22H390` in [`Sources/Liter8Core/Firmware/IPSWManifest.swift`](../../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L940); [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`](../../runs/docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16) predates the maintainer's run)
- **Research & reference inputs:**
  - [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`](../../runs/IPHONE11_6_22H390_RUNBOOK.md)
  - [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md`](../../plans/IPHONE11_4_IOS18_PORT_DESIGN.md)
  - [`docs/plans/IPHONE11_4_22H390_PHASE_A.md`](../../plans/IPHONE11_4_22H390_PHASE_A.md)
  - [`docs/research/UNTETHERED_BOOTCHAIN.md`](../../research/UNTETHERED_BOOTCHAIN.md)
  - [`docs/research/UNTETHERED_NVRAM_AND_ONDISK.md`](../../research/UNTETHERED_NVRAM_AND_ONDISK.md)
  - [`docs/research/UNTETHERED_TSS_ONDEVICE.md`](../../research/UNTETHERED_TSS_ONDEVICE.md)
  - [`docs/research/UNTETHERED_USERSPACE_REBOOT.md`](../../research/UNTETHERED_USERSPACE_REBOOT.md)
  - [`docs/research/UNTETHERED_ARTIFACTS_INVENTORY.md`](../../research/UNTETHERED_ARTIFACTS_INVENTORY.md)

---

## 1. Intent and the Why

Today, every cold or full reboot of a Liter8-provisioned **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 T8020) on iOS 18.7.12 (`22H390`)** requires a Mac and an RP2350 running `usbliter8` to re-enter pwn DFU and stream a patched `iBSS.raw` followed by ticket-signed `iBEC`, coprocessor firmware, `StaticTrustCache` (on normal boot; `normalBootUsesStaticTrustCache: true`), `DeviceTree`, `SEP`, and `Kernelcache` (`liter8 fw boot --board d331pap --experimental`). Unlike A13/iOS 27 (`n104ap`, where SPTM/TXM behavior is *measured on n104, UNVERIFIED on d331*), A12 T8020 on `22H390` uses **PPL** and ships **no SPTM, no TXM, and no PMP** (`optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`, while `WCHFirmwareUpdater` ships and stays mandatory), and requires **`preservesIM4PCompression: true`** on d331.

The operator's goal is to reboot a Liter8-provisioned `iPhone11,6` (`d331pap`, `22H390`) **from the device itself** and return to a jailbroken iOS 18.7.12 session without needing the Mac and RP2350 on every reboot.

Five primary-source research notes and the repository's `22H390` firmware baselines establish the hard hardware boundary on production A12 (`iPhone11,6` / `d331pap`, T8020) iOS 18.7.12 (`22H390`):

1. **No public full-reboot untether exists for A12 T8020 iOS 18.7.12 (`22H390`).** SecureROM, LLB, and iBoot `11881.140.96` enforce Image4 certificate-chain and manifest digest verification on all on-disk flash and Preboot images; `usbliter8` executes only in volatile SRAM via RP2350 PIO USB host transfers (`UNTETHERED_BOOTCHAIN.md`, `UNTETHERED_NVRAM_AND_ONDISK.md`, `UNTETHERED_ARTIFACTS_INVENTORY.md`). Public semi-untethered `Dopamine` stops at iOS 18.7.1 in the iOS 18 line on A12/A13 (and 26.0.1 overall; `UNTETHERED_BOOTCHAIN.md` §1.2), leaving `18.7.12` (`22H390`) with no public runtime kernel/PPL exploit chain.
2. **On-device TSS signing cannot bypass SecureBoot.** Even though an unsandboxed iOS process with network access can query `gs.apple.com/TSS/controller?action=2`, Apple TSS only signs unmodified `BuildManifest.plist` digests, and stock iBoot `11881.140.96` rejects patched payloads (`UNTETHERED_TSS_ONDEVICE.md`).
3. **A userspace reboot (`reboot3(RB2_USERREBOOT)`) keeps the patched `xnu-11417` kernel, PPL patches (`kernel-ppl-trust-cache`, `kernel-ppl-restricted-entitlements`), loaded `StaticTrustCache`, and kernel personas in memory** while restarting PID 1 (`/sbin/launchd`) and all userspace daemons (`UNTETHERED_USERSPACE_REBOOT.md`). *(Contrast: on A13 iOS 27 `n104ap`, `reboot3` also preserves permissive TXM `boot-permissive` and `RestoreTrustCache` in memory — measured on n104, UNVERIFIED on d331, and TXM is absent by design on d331/`22H390`.)*

The honest, evidence-backed form of the operator's goal for this codebase is therefore **semi-tethered via userspace reboot**: an on-device System helper (`/usr/local/bin/l8reboot`, plus a rootless wrapper at `/var/jb/usr/bin/l8reboot`) and a host-side orchestration command (`liter8 fw userspace-reboot --board d331pap --experimental [--check]`) that restart userspace cleanly while preserving the active tethered jailbreak, without overclaiming full-reboot untethering or hardware validation on `d331pap`.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Provide a device-agnostic native, universal (`arm64`+`arm64e`), ad-hoc-signed System-volume helper `/usr/local/bin/l8reboot` that works across `T8020` (`22H390`) and `T8030` and:
  - Reports whether the current boot is running Liter8's patched kernel (`l8reboot status`, matching `"/PATCHED_ARM64_"` in `uname.version`, which reads `"/PATCHED_ARM64_T8020"` on `22H390` `xnu-11417.140.69.706.66~1`).
  - Fails closed if invoked without root or outside a Liter8-patched kernel.
  - Clears `/var/jb/.lhook_enabled` before triggering `reboot3(RB2_USERREBOOT)` so `lhook` (weak-loaded by `22H390` `/sbin/launchd` patched via `--reclaim-metadata`) does not inject prematurely during PID 1 re-exec (since `kern.bootsessionuuid` does not change across userspace reboots).
- Install and verify `/usr/local/bin/l8reboot` (plus its root-only pinned SHA-256 record `/private/var/root/.liter8/l8reboot.sha256`) during `fw provision --board d331pap --experimental [--check]`, alongside `22H390`'s `--reclaim-metadata` launchd patching and four measured rootfs guards (`launchd` `e2323c09…`, cache `e1a88838…`, `628` daemons, `58` Setup controllers).
- Install and verify a rootless wrapper at `/var/jb/usr/bin/l8reboot` during `fw finalize --board d331pap --experimental [--check]`, so an operator can trigger a userspace reboot directly from an on-device terminal app (`sudo /var/jb/usr/bin/l8reboot`) with no Mac attached, or over SSH from any computer.
- Provide `liter8 fw userspace-reboot` (requiring `--board d331pap --experimental` on `22H390` because `iphone11,6-d331pap-22H390` is `.experimental` in a multi-board IPSW) over normal-boot SSH to verify device state, trigger `l8reboot`, poll Dropbear to return, and verify that `com.jbboot` ran again and `pfwatch` + patched kernel are active.
- Update `README.md`, `device/README.md`, `CODEBASE_GUIDE.md`, `docs/BACKLOG.md`, and add an operator-only runbook (`docs/runs/UNTETHERED_RUNBOOK.md`) retargeted to `iPhone11,6` (`d331pap`, `22H390`) with an explicit hardware-unverified list.
- Cover all host-testable layers with automated tests: host Mach-O/signature build tests (`Tests/l8reboot-tests.py`), structural provisioning/finalize tests (`Tests/l8reboot-provision-assert.sh`), `Makefile` `integration:` wiring, Swift CLI tests (`Tests/cli_assert.sh`, `Tests/fw-workflow-integration.sh` including `--board d331pap --experimental` gating for `fw userspace-reboot`), and mocked-SSH Python workflow tests (`Tests/userspace-reboot-tests.py`, `Tests/python-workflow-tests.py`).

### Non-Goals
- **Full-reboot untether:** Full reboot still needs Mac + RP2350 (`fw boot --board d331pap --experimental`). A full cold reboot, battery drain, power-off, forced DFU, kernel panic, or software update reloads Apple's stock kernel and PPL state from flash/Preboot and drops all volatile kernel/trustcache patches.
- **Adding `kernel-codesign-invalid` relaxation for `xnu-11417`:** Out of scope for this work. On `22H390`, `kernel-boot-jit` carries `kernel-ppl-trust-cache`, `kernel-ppl-restricted-entitlements`, and `kernel.exception-port.behavior-enforcement`, and registers **no** `kernel-codesign-invalid` variant (`ppl-allow-invalid`, `vm-fault-cs-bypass`, `vm-map-protect` are absent from `boot-jit` on `xnu-11417`). Tweaks that rewrite signed executable pages (e.g., ElleKit `MSHookFunction`) are expected to fail with `CODESIGNING / Invalid page`, and runtime tweak stability remains unverified on `d331pap`.
- **Promoting `d331pap` past `.experimental`:** `iphone11,6-d331pap-22H390` remains `.experimental` in code until a device-run record is added under `docs/runs/`; the maintainer reports `iPhone11,6` as hardware-tested on `main`, including `--with-sep`.
- **On-device launcher app icon:** No iOS `.app` bundle or SpringBoard icon is built in this change (recorded in `docs/BACKLOG.md`).
- **On-device TSS or NVRAM nonce management:** Out of scope; proven insufficient for booting patched images on stock iBoot.
- **Stock-boot guarantee:** Whether a Liter8-provisioned device can cleanly boot stock iOS after a full reboot (with System-volume modifications, `--reclaim-metadata`-patched `/sbin/launchd`, and `launchd.plist` overrides on disk) is **UNVERIFIED** on hardware (on both `d331pap` and `n104ap`) and is never claimed or guaranteed here.

### Anti-Goals
- Never call `reboot(2)` or `kill(1, SIGTERM)` from `l8reboot` (those trigger a full hardware reboot or kernel panic, losing the patched kernel).
- Never make userspace reboot default-on or automatic in any existing `fw` command.
- Never bypass or weaken `DeviceWorkflowRegistry` `.experimental` / `--board` disambiguation on multi-board `22H390` IPSWs (`iPhone11,2`/`iPhone11,4`/`iPhone11,6`).
- Never weaken existing `fw provision`, `fw finalize`, `22H390` rootfs/launchd guards, or `lhook` fail-closed guards.
- Never claim hardware verification without an operator device run: the restore/boot/reboot on `d331pap` is maintainer-reported without a `docs/runs/` record, the userspace-reboot path has had no device run at all, and E07 (`docs/aks-research/E07-passcode-milestone-recon.md:171-173`) previously observed a black-screen/USB-dead state after `launchctl reboot userspace` (*measured on n104, UNVERIFIED on d331*), so hardware behavior on `iPhone11,6` (`d331pap`, `22H390`) remains strictly **UNVERIFIED**.

---

## 3. Approaches Considered

| Approach | Description | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A. Boot-chain untether / on-device BootROM re-trigger** | Persist patched `iBSS`/`iBEC`/`kernelcache` on Preboot or re-trigger DFU/`usbliter8` from iOS. | Impossible on production A12 T8020 iOS 18.7.12 (`22H390`) with public primitives: SecureROM/LLB/iBoot `11881.140.96` verify Image4 chains against Apple's root CA, `usbliter8` requires external RP2350 PIO USB host transfers, and public semi-untethered `Dopamine` stops at iOS 18.7.1 in the iOS 18 line (and 26.0.1 overall; `UNTETHERED_BOOTCHAIN.md`, `UNTETHERED_NVRAM_AND_ONDISK.md`). | **Ruled out** |
| **B. `ldrestart`-style daemon stop** | Stop running launchd jobs via XPC (`ROUTINE_STOP`) without re-execing PID 1. | Leaves PID 1, `usrctl_full()`, IOKit driver state, and stale launchd job state un-reset (`UNTETHERED_USERSPACE_REBOOT.md` §3.1). Does not reload `/System/Library/xpc/launchd.plist`. | **Rejected** |
| **C. Semi-tethered userspace reboot (`reboot3(RB2_USERREBOOT)`)** | Native System binary `/usr/local/bin/l8reboot` + `/var/jb/usr/bin/l8reboot` wrapper + `liter8 fw userspace-reboot --board d331pap --experimental [--check]`. | Preserves patched `xnu-11417` kernel, PPL patches (`kernel-ppl-trust-cache`, `kernel-ppl-restricted-entitlements`), loaded `StaticTrustCache`, and persona 99 across a full userspace restart (`POSIX_SPAWN_SETEXEC` of `/sbin/launchd` + `usrctl(0)`). Full reboot still needs Mac + RP2350 (`fw boot --board d331pap --experimental`). Hardware behavior on A12 T8020 iOS 18.7.12 (`d331pap`) is **UNVERIFIED for the userspace-reboot path** (restore and normal boot are maintainer-reported; userspace reboot has had no device run). | **Picked** |

---

## 4. What a Userspace Reboot Keeps vs. Does Not Survive (`d331pap` / `22H390`)

### What a Userspace Reboot Keeps
- **In-memory patched XNU `11417.140.69.706.66~1` kernel** (including `/PATCHED_ARM64_T8020` version string, SSV panic bypasses, AMFI, boot-policy/persona, SEP, credential-manager, sandbox-public, valeria, `kernel.exception-port.behavior-enforcement`, and **PPL** patches `kernel-ppl-trust-cache` + `kernel-ppl-restricted-entitlements`; **no SPTM, TXM, or PMP** exists on A12 T8020 `22H390`, and **no `kernel-codesign-invalid`** relaxation is present in `boot-jit` on `xnu-11417`). *(Permissive TXM `boot-permissive` and `kernel-codesign-invalid` on A13 iOS 27 are measured on n104, UNVERIFIED on d331.)*
- **Loaded `StaticTrustCache` (`trst`)** on normal boot (`normalBootUsesStaticTrustCache: true` for `iphone11,6-d331pap-22H390`). *(Normal boot using `RestoreTrustCache` is measured on n104, UNVERIFIED on d331.)*
- **Kernel personas** (e.g., `persona 99` allocated by `personaalloc`, which lives in XNU's global persona list and is not cleared by `usrctl_full()`, per XNU source inspection; live behavior **UNVERIFIED** on d331 hardware).
- **Boot-session UUID (`kern.bootsessionuuid`)** — stays identical because `IOPMrootDomain::start()` sets it once per cold boot.
- **Persistent System/Data files** (`/usr/local/bin/*`, `/usr/lib/lhook`, `--reclaim-metadata`-patched `/sbin/launchd`, `/System/Library/xpc/launchd.plist` with 628+3 jobs, `/var/jb/*`, `/var/jb/.lhook_autoenable`).

### What a Userspace Reboot Does Not Survive
- **All running userspace processes** (including SpringBoard, Dropbear SSH sessions, `pfwatch`, `ddiwatch`, and PID 1's prior address space — `/sbin/launchd` re-execs via `POSIX_SPAWN_SETEXEC`). *(Note: normal-boot runtime behavior of `pfwatch`, `ddiwatch`, and userland shims was measured on n104, UNVERIFIED on d331.)*
- **IOKit drivers torn down by `kern.willuserspacereboot`** and kernel caches purged by `usrctl_full()` (POSIX shm/sem caches, ATM, identity resolver).
- **Volatile per-session `lhook` enable file** (`/var/jb/.lhook_enabled`), which `l8reboot` explicitly removes before `reboot3` so `lhook` stays off during early PID 1 re-exec and is re-enabled by `l8boot` only after SpringBoard settles.

### What Still Needs the Mac + RP2350 (`fw boot --board d331pap --experimental`)
- **Full reboot** (holding power / `reboot(2)` / Settings shutdown / kernel panic / watchdog hardware reset).
- **Battery drain or power loss.**
- **Forced DFU / recovery mode / iOS restore or update.**
- **Recovery from a hung userspace reboot** (in E07, `launchctl reboot userspace` left a black screen and dead USB — *measured on n104, UNVERIFIED on d331*; additionally on `22H390`, `d331pap` iBSS display plans are empty so Summit display-init behavior on `d331pap` is itself unverified).

---

## 5. Design Rulings

Every call below is recorded as an orchestrator decision (with rationale and cost if wrong):

1. **Exact `reboot3` prototype and flag (`RB2_USERREBOOT`):**
   - *Call:* Declare `extern int reboot3(uint64_t flags, ...);` and `#define RB2_USERREBOOT 0x2000000000000000ULL`, calling `reboot3(RB2_USERREBOOT)`. Never call `reboot()` or `kill(1, SIGTERM)`.
   - *Why:* Primary sources (`ProcursusTeam/launchctl`, `opa334/Dopamine`, `palera1n/jbinit`, `apple/security-pcc`, `system_cmds/reboot.c`) prove `reboot3` is a userspace `libxpc`/`libSystem` function taking `RB2_USERREBOOT` (`1ULL << 61`), not a kernel syscall and not `RB2_USEROUTFIN`.
   - *Cost if wrong:* If iOS 18.7.12 (`22H390`) `libSystem.B.dylib` alters `_reboot3`, link or runtime resolution fails closed; easily adjusted if a different symbol is needed.

2. **Minimal entitlements on `l8reboot` (`device/reboot/l8reboot.entitlements`):**
   - *Call:* Sign `l8reboot` ad-hoc with `-Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc` granting `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`), modeled on `device/ddiwatch/ddiwatch.entitlements`. Explicitly forbid `get-task-allow` and `task_for_pid-allow`.
   - *Why:* Primary sources (`Procursus/build_misc/entitlements/launchctl.xml:33-50`, `Dopamine/BaseBin/launchdhook/src/daemon_hook.m:62-72`, `palera1n/jbinit/src/payload/jailbreakd/reboot3.c:47-69`) prove `launchd` enforces `com.apple.private.xpc.launchd.userspace-reboot` (and platform-binary status) on `reboot3(RB2_USERREBOOT)`. Note also that on A12 T8020 `22H390` (PPL, no TXM), ad-hoc System binaries pass via `kernel-ppl-trust-cache` (`loaded-trust-cache-true-v1`) and `StaticTrustCache` (`trst`), without `get-task-allow`.
   - *Cost if wrong:* Changing entitlements is a 2-line edit in `device/reboot/l8reboot.entitlements` + `build.sh`.

3. **Pre-reboot `/var/jb/.lhook_enabled` cleanup:**
   - *Call:* Before calling `reboot3(RB2_USERREBOOT)`, `l8reboot` unlinks `LHOOK_ENABLE_PATH` (`/var/jb/.lhook_enabled`, configurable via macro for host tests), ignoring `ENOENT` and failing closed on unexpected unlink errors.
   - *Why:* `UNTETHERED_USERSPACE_REBOOT.md` proved `kern.bootsessionuuid` does NOT change across userspace reboots. Leaving `/var/jb/.lhook_enabled` in place causes `lhook` (weak-loaded on `22H390` via `--reclaim-metadata`-patched `/sbin/launchd`) to inject into early launchd children during PID 1 re-exec, violating `device/launchdhook/SESSION_GUARD.md`. Clearing it lets `com.jbboot` -> `l8boot` safely re-enable injection 20s after SpringBoard settles when `/var/jb/.lhook_autoenable` is present. (Note: on `22H390`, `boot-jit` carries no `kernel-codesign-invalid` relaxation, so even when `lhook` enables, signed-page rewriting tweaks remain unverified and expected to fault.)
   - *Cost if wrong:* Minimal — if injection was manually enabled without `.lhook_autoenable`, the user must run `lhookctl enable` again after userspace reboot, which is the safer fail-closed default.

4. **Jailbroken-boot proof in `l8reboot status`:**
   - *Call:* `l8reboot status` inspects `uname(&u)` (`u.version`) for the substring `"/PATCHED_ARM64_"` (patched into every Liter8 normal/restore kernelcache by [`Sources/Liter8Core/Resolvers/Kernel/KernelIdentityResolver.swift`](../../../Sources/Liter8Core/Resolvers/Kernel/KernelIdentityResolver.swift#L3-L60) — yielding `"/PATCHED_ARM64_T8020"` on `22H390` `d331pap`). It prints `JAILBROKEN` (exit 0) when present, and `NOT_JAILBROKEN` (exit 1) otherwise, along with a concise diagnostic line (`euid=... lhook_session=...`). Running `l8reboot` with no arguments requires `geteuid() == 0` AND `"/PATCHED_ARM64_"` in `uname.version`, refusing otherwise.
   - *Why:* Unlike an on-disk marker, `utsname.version` comes directly from the running kernel in RAM and cannot be spoofed by stale Data-volume files after a stock boot. Keeping the platform-agnostic `"/PATCHED_ARM64_"` prefix supports `T8020` (`22H390`) and `T8030` (`n104ap`) uniformly.
   - *Cost if wrong:* If a future Liter8 kernel profile omits `KernelIdentityResolver`, `l8reboot` will fail closed instead of blindly calling `reboot3` — easy to extend if needed.

5. **Plain rootless shell wrapper instead of `.deb`:**
   - *Call:* Ship `device/reboot/l8reboot-wrapper.sh` (POSIX `#!/bin/sh`, `exec /usr/local/bin/l8reboot "$@"`, failing closed with a clear message if `/usr/local/bin/l8reboot` is missing) installed directly to `/var/jb/usr/bin/l8reboot` (mode `0755`, root-owned) by `device/finalize.sh` and verified by `device/finalize.sh --check` (hash-pinned against the local source file). Do **not** introduce `dpkg-deb` package building.
   - *Why:* `UNTETHERED_ARTIFACTS_INVENTORY.md` §3.1 confirmed Liter8 has zero `dpkg-deb` usage anywhere in `device/` or `scripts/`. A plain hash-verified wrapper installed by `fw finalize` is the smallest correct form, matches `tweaksign` in `finalize.sh`, and works identically under Procursus `sudo /var/jb/usr/bin/l8reboot` (`libiosexec` redirects `#!/bin/sh` -> `/var/jb/bin/sh`).
   - *Cost if wrong:* Wrapping the script in a `.deb` later is purely additive and non-breaking.

6. **Pinned hash state file for `l8reboot`:**
   - *Call:* `device/sshrd_provision.sh` installs `/mnt1/usr/local/bin/l8reboot` via the standard atomic `.usbl8r-new` + host readback SHA-256 + `codesign -v` pattern, and writes its 64-hex SHA-256 digest to `/mnt2/root/.liter8/l8reboot.sha256` (directory `0700`, file `0600`, root-owned — runtime path `/private/var/root/.liter8/l8reboot.sha256`). `fw provision --check` verifies both the System binary and the state file.
   - *Why:* Gives `fw userspace-reboot` a tamper-evident on-device pin to compare against `/usr/local/bin/l8reboot`'s live SHA-256 over normal-boot SSH without needing SSHRD or the host build directory.
   - *Cost if wrong:* None; strictly additive.

7. **Host CLI `liter8 fw userspace-reboot [--board <board>] [--experimental] [--check]`:**
   - *Call:* Add `UserspaceReboot` subcommand to [`Sources/Liter8CLI/FirmwareCommands.swift`](../../../Sources/Liter8CLI/FirmwareCommands.swift#L634-L655) (`FirmwareCommonOptions`, `FirmwarePreparedOptions`, `CheckOnlyOption`), wire `"userspace-reboot"` in [`FirmwareWorkflowRunner.swift`](../../../Sources/Liter8CLI/FirmwareWorkflowRunner.swift#L188-L303) and [`FirmwareScriptRunner.swift`](../../../Sources/Liter8CLI/FirmwareScriptRunner.swift#L13-L30) to [`scripts/device_userspace_reboot.py`](../../../scripts/device_userspace_reboot.py).
   - *Why:* Swift owns firmware identity validation, `--board d331pap` disambiguation on multi-board `22H390`, and `.experimental` opt-in enforcement (`iphone11,6-d331pap-22H390` refuses without `--board d331pap --experimental`), while Python owns SSH/`iproxy` transport, readback verification, bounded polling (`5s` interval, `600s` max), and post-reboot `jbboot.log` + `pfwatch` + `l8reboot status` verification without any device-class branches or offsets. Mirrors `fw finalize` / `fw setup-shell` cleanly.
   - *Cost if wrong:* Self-contained action; zero impact on any existing `fw` command.

8. **Binding Operator Correction Ruling — Retarget to iPhone XS Max (`iPhone11,6` / `d331pap`, `22H390`):**
   - *Call:* Retarget all research notes, design spec, implementation plan, runbook, and user documentation from the original `n104ap`/iOS 27 framing to **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 T8020) on iOS 18.7.12 (`22H390`, kernel `xnu-11417.140.69.706.66~1`, iBoot `11881.140.96`)**, keep `iphone11,6-d331pap-22H390` at `.experimental` (`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed), keep device-agnostic C/Python/Swift logic intact, add `--board d331pap --experimental` integration test coverage for `fw userspace-reboot`, and keep `Tests/l8reboot-tests.py` + `Tests/l8reboot-provision-assert.sh` wired in `Makefile`.
   - *Why:* Explicit operator correction overriding the initial brief's `n104ap`/iOS 27 framing so documentation, planning, and integration gating match the operator's actual hardware target without fabricating device runs or bypassing `.experimental` / `--board` invariants.
   - *Cost if wrong:* None (explicit operator override); runtime code remains portable across T8020 (`22H390`) and T8030 (`n104ap`).

---

## 6. Component Architecture

### 6.1 `device/reboot/`
- `l8reboot.c`:
  - `usage: l8reboot [status]` (anything else prints usage to stderr and exits `2`).
  - `status`: checks `uname()` for `"/PATCHED_ARM64_"` (overridable via `L8REBOOT_UNAME_VERSION` macro for host unit tests; matches `"/PATCHED_ARM64_T8020"` on `22H390`), checks `lhook_session_enabled()`, prints `JAILBROKEN` (exit `0`) or `NOT_JAILBROKEN` (exit `1`) plus `euid=<uid> lhook_session=<on|off>`.
  - Default (no args):
    1. Require `geteuid() == 0` (overridable via `L8REBOOT_REQUIRE_ROOT` macro for host tests).
    2. Require patched kernel (`"/PATCHED_ARM64_"` in `uname.version`).
    3. Unlink `LHOOK_ENABLE_PATH` (`/var/jb/.lhook_enabled`); fail closed if `errno != ENOENT`.
    4. Call `reboot3(RB2_USERREBOOT)` (overridable via `L8REBOOT_DRY_RUN` macro for host tests). If `reboot3` returns non-zero, print error with `errno` and exit `1`.
- `l8reboot.entitlements`: XML plist with `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`).
- `build.sh`: Patterned on `device/boothelper/build.sh` and `device/ddiwatch/build.sh`. Universal `arm64`+`arm64e`, `-miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror`, `-I ../launchdhook`, ad-hoc `ldid -Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc`, verifies slices, `flags=0x2(adhoc)`, `codesign -v`, exact entitlements (and absence of `get-task-allow` / `task_for_pid-allow` / `__interpose`).
- `l8reboot-wrapper.sh`: POSIX `#!/bin/sh` wrapper checking `[ -x /usr/local/bin/l8reboot ]` and running `exec /usr/local/bin/l8reboot "$@"`, failing closed with exit `127` if missing.

### 6.2 Provisioning and Finalize Integration (and `22H390` Guards)
- `device/fetch_payloads.sh`: Builds `device/reboot/l8reboot` inside `wants helpers` via `cd reboot && ./build.sh` and verifies `flags=0x2(adhoc)` + `codesign -v` alongside `l8boot` (and for `22H390`'s `16`-byte-slack `/sbin/launchd`, passes `--reclaim-metadata` to `launchdhook/patch_launchd.py` followed by `resign_pagehashes.py` and `verify_diff.py`).
- `device/sshrd_provision.sh`:
  - Enforces the Swift-exported profile guards (`22H390`: `LAUNCHD_SHA` `e2323c09…`, `LAUNCHD_CACHE_SHA` `e1a88838…`, `LAUNCHD_CACHE_DAEMONS` `628`, `SETUP_METHODS` `58`) and re-derives `--reclaim-metadata` launchd checks when needed.
  - Installs `/mnt1/usr/local/bin/l8reboot` atomically (`.usbl8r-new`, readback SHA-256 + `codesign -v`, `chmod 0755`, `mv -f`, post-move readback).
  - Writes its 64-hex SHA-256 to `/mnt2/root/.liter8/l8reboot.sha256` (`chmod 0700 /mnt2/root/.liter8`, `chmod 0600`, readback verified).
  - In `--check` (`verify`), reads back `/mnt1/usr/local/bin/l8reboot` and `/mnt2/root/.liter8/l8reboot.sha256` and verifies SHA-256 match + `codesign -v` + `0600`/UID `0`.
- `device/finalize.sh`:
  - Installs `device/reboot/l8reboot-wrapper.sh` atomically to `/var/jb/usr/bin/l8reboot` (`0755`, `0:0`) with host SHA-256 readback verification.
  - In `--check`, verifies `/var/jb/usr/bin/l8reboot` exists, is a non-symlink regular file, UID `0`, mode `0755`, and matches the bundled wrapper SHA-256.

### 6.3 Host CLI (`liter8 fw userspace-reboot`)
- `Sources/Liter8CLI/FirmwareCommands.swift`: `UserspaceReboot` subcommand on `Firmware` with `FirmwareCommonOptions` (`--work-dir`, `--board`, `--experimental`), `FirmwarePreparedOptions`, and `CheckOnlyOption` (`--check`). Help abstract and discussion explicitly state `(hardware-unverified)` and `"stock cold-boot behavior is unverified"`.
- `Sources/Liter8CLI/FirmwareWorkflowRunner.swift` & `FirmwareScriptRunner.swift`: `runPreparedAction` validates the extracted `BuildManifest.plist` on disk, requires `--board d331pap` and `--experimental` for `iphone11,6-d331pap-22H390`, emits `LITER8_EXPERIMENTAL_WORKFLOW=1` (and omits `LITER8_LAUNCHD_*` rootfs-only vars), and dispatches `"userspace-reboot"` to `scripts/device_userspace_reboot.py`.
- `scripts/device_userspace_reboot.py`:
  - Loads `Context.load()`, validates `LITER8_FW_ACTION == "userspace-reboot"`, reads `LITER8_CHECK_ONLY == "1"`.
  - `_find_iproxy()` searches `PATH` then `HOMEBREW_BINARY_DIRECTORIES`; automatically starts `iproxy 2222:22` on default `localhost:2222` if probing fails, and `_stop_iproxy()` cleans it up in `finally` (handling `TimeoutExpired`/`OSError` after `kill()`). Uses `device/askpass-sshpass` with `-o LogLevel=ERROR` and Dropbear flags.
  - Refuses SSHRD (`mount` containing `md0 on /`).
  - Preflight checks (both `--check` and normal mode):
    1. `/usr/local/bin/l8reboot` exists and is executable.
    2. `/private/var/root/.liter8/l8reboot.sha256` exists (not symlink) and holds a single 64-lowercase-hex digest matching live readback SHA-256 of `/usr/local/bin/l8reboot`.
    3. `/var/jb/usr/bin/l8reboot` exists and is executable.
    4. `/usr/local/bin/l8reboot status` exits 0 and prints `JAILBROKEN` (secret-scrubbed on error).
  - In `--check`: reports readiness + limitation note (`does NOT prove hardware reboot3 execution`) and exits 0.
  - Without `--check`:
    1. Records pre-reboot count of `=== jbboot start ===` lines in `/var/mobile/jbboot.log` and whether `/var/jb/.lhook_autoenable` is present.
    2. Executes `/usr/local/bin/l8reboot` over SSH (treating `rc in (0, 255)` or `_SshTimeoutError` during teardown as normal, while failing closed immediately on explicit refusal exit codes).
    3. Polls Dropbear SSH in a `deadline`-bounded loop (`poll_interval=5.0`, `timeout=600.0`), restarting owned `iproxy` if it died during teardown, and checks `/sbin/mount` (immediate fail on `md0 on /`), `l8reboot status` (immediate fail on exit `1` + `NOT_JAILBROKEN`), strictly incremented `jbboot.log` start count, and `/bin/ps aux` containing `pfwatch`.

### 6.4 Testing Strategy
- `Tests/l8reboot-tests.py` (`12` tests): Host-compiled behavioral tests of `l8reboot.c` (macro-injected `L8REBOOT_UNAME_VERSION`, `L8REBOOT_REQUIRE_ROOT`, `L8REBOOT_DRY_RUN`, `LHOOK_ENABLE_PATH`, real host `uname`, `status`, stock refusal, non-root refusal, `.lhook_enabled` unlink + `ENOENT` tolerance, invalid args), `L8RebootWrapperTests`, `resolve_ldid` Intel Mac fallback, and `L8RebootIOSSDKBuildTests` (universal `arm64`+`arm64e`, `flags=0x2(adhoc)`, `Identifier=com.liter8.l8reboot`, exact entitlements, no `get-task-allow`/`task_for_pid-allow`/`__interpose`, `_reboot3` import and no `_reboot`/`_kill`).
- `Tests/l8reboot-provision-assert.sh` (`43` checks): Source-level structural + `sh -n`/`zsh -n` syntax checks across `fetch_payloads.sh`, `sshrd_provision.sh`, `finalize.sh`, `.gitignore`, `build.sh`, and `l8reboot-wrapper.sh`.
- `Makefile`: Wires both `python3 Tests/l8reboot-tests.py` and `bash Tests/l8reboot-provision-assert.sh` into `integration:`.
- `Tests/userspace-reboot-tests.py` (`32` tests, AST-verified PyUSB-free, also loaded by `Tests/python-workflow-tests.py`): Mocked-SSH tests for `device_userspace_reboot.py` covering `--check`, SSHRD refusal, `NOT_JAILBROKEN` refusal, SHA-256 mismatch/malformed pin refusal, missing binary/wrapper refusal, trigger refusal vs timeout/disconnect, unified polling races/timeouts, `iproxy` lifecycle/cleanup, and secret redaction.
- `Tests/cli_assert.sh`: Help/option-isolation checks for `fw userspace-reboot [--check]`.
- `Tests/fw-workflow-integration.sh`: Swift-to-Python dispatch, env scrubbing, `.experimental` refusal/opt-in, and `22H390` multi-board (`d331pap` / `d331ap`) `--board` + `--experimental` gating coverage for `fw userspace-reboot` (verifying `preservesIM4PCompression: true`, `normalBootUsesStaticTrustCache: true`, `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`, `boardID: 26`, `chipID: 0x8020`, `build: "22H390"`).
- `Tests/Liter8CoreTests/` (`IPSWManifestTests`, `FirmwareWorkflowContextTests`, `FirmwareProfileTests`, `ReleaseFixtureTests`): Already assert `iphone11,6-d331pap-22H390` `.experimental` gating, `--board d331pap`, `StaticTrustCache`, `preservesIM4PCompression: true`, and `optionalPassthroughFirmware`.

---

## 7. Left to the Builder / Hardware-Unverified Boundary

- Exact C helper function decomposition inside `device/reboot/l8reboot.c` and Python helper decomposition inside `scripts/device_userspace_reboot.py`.
- Exact CLI help wording and progress log formatting (keeping secrets/nonces/credentials out of all logs).
- Exact test case naming beyond the required behaviors above.
- **All on-device execution on `iPhone11,6` (`d331pap`, `22H390`)**: Because no run record under `docs/runs/` yet documents the `d331` restore, SSHRD boot, provisioning pass (`--reclaim-metadata` launchd), normal boot (`preservesIM4PCompression: true`, `StaticTrustCache`, `kernel-ppl-trust-cache`, `kernel-ppl-restricted-entitlements`), or `reboot3(RB2_USERREBOOT)`, every hardware effect remains **operator-only and hardware-unverified** until recorded in a new `docs/runs/` log per [`docs/runs/UNTETHERED_RUNBOOK.md`](../../runs/UNTETHERED_RUNBOOK.md) and [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`](../../runs/IPHONE11_6_22H390_RUNBOOK.md).
