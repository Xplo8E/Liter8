# RootHide / 22H390 Sileo, Stale Apps, Passcode & Proactive Audit Design

**Date:** 2026-12-18
**Target Device (live evidence):** iPhone XS Max (`iPhone11,6` / `d331pap`), iOS `18.7.12` (`22H390`), `--with-sep --tfp0`, RootHide mode (`$JB = /private/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0`, `$SEC = /private/var/mobile/Containers/Shared/AppGroup/.jbroot-E8CAE29F5E2392B0`)
**Base Commit:** `6c78641`

## 1. Intent & Goals

Fix all three user-reported regressions after migrating to RootHide on `22H390` plus concrete bugs uncovered by a proactive live + codebase audit, without weakening any security/fail-closed guard or touching the sealed System volume (`/mnt1`) live:

1. **Bug 1 (Sileo crash on launch):** Fix `Sileo.app/Sileo` `LC_RPATH` so stock `dyld` resolves `@rpath/liblzma.5.dylib` from `<jbroot>/usr/local/lib/`, enforce the invariant in `fetch_payloads.sh` and `finalize.sh`, and verify Sileo launches cleanly on hardware.
2. **Bug 2 (Unremovable stale rootless apps):** Unregister orphaned `/private/var/jb/Applications/*.app` (`com.opa334.TrollStoreLite`, `wiki.qaq.iGhostVT`) safely via `uicache -u /rootfs<path>`, clean their orphaned residuals, and add automated, idempotent orphan cleanup to `device/finalize.sh` and `device/roothide/l8roothide.c`.
3. **Bug 3 (Domestic software passcode `l8localauth`):** Fix the `$SEC/var/mobile/Library` `root:mobile 0755` ownership bug that blocks `l8acm.master` creation (`EACCES`), ensure `finalize.sh` repairs ownership (including on `T8020`) and restarts `coreauthd` when `.liter8-localauth` is armed, arm `.liter8-localauth` live, and verify `SpringBoard`, `Preferences`, and `coreauthd` load `l8localauth.dylib` with zero crashes.
4. **Bug 4 (Proactive audit fixes):**
   - **4a (System-volume helpers, effective next SSHRD provision):** Grant `platform-application`, `com.apple.private.security.no-container`, `com.apple.private.security.storage.AppBundles`, and `com.apple.private.security.storage.AppDataContainers` to `l8boot`, `l8reboot`, and `l8roothide`, and fix the entitlement verification loop in `device/sshrd_provision.sh`.
   - **4b (Host script):** Fix `device/setup_debugger.sh` to write into `${JBROOT}` using Procursus `tee` instead of unentitled `/bin/cat >` in `roothide` mode.
   - **4c (Tracked hardware/kernel gaps — out of scope for this patchset, documented with evidence):**
     - `22H390` OS-wide `setuid` elevation stays at `uid=501` despite `MNT_NOSUID` cleared and `P_SUGID` set (requires private `22H390` kernelcache analysis of `exec_handle_sugid` / `Sandbox` / `AMFI`).
     - `fileproviderd` ExtensionKit `Code=2` when connecting to `LocalStorageFileProvider` / `CloudDocs` under synthetic persona `FEEDEEEE-...` (tracked for follow-up `l8files` / `extensionkitservice` investigation).
     - `task_for_pid(0)` remains hardware-unverified on `22H390` (no `tfp0` probe binary deployed; static/fixture verified only).

## 2. Approaches Considered

- **Bug 1 (Sileo `LC_RPATH`):**
  - *Option A (Chosen):* Patch `Sileo.app/Sileo` in `device/fetch_payloads.sh` (before signing) with `install_name_tool -rpath /var/jb/usr/local/lib @loader_path/.jbroot/usr/local/lib` and `-delete_rpath /var/jb/usr/lib`, and assert both `@loader_path/.jbroot/usr/local/lib` present and zero `/var/jb` rpaths in `fetch_payloads.sh` and `finalize.sh`. Keeps stock `dyld` untouched and requires zero symlinks under `/var/jb`.
  - *Option B (Rejected):* Symlink `liblzma.5.dylib` into `<jbroot>/usr/lib/`. Fragile across `dpkg` upgrades and leaves stale `/var/jb/*` rpaths in `Sileo`.
- **Bug 2 (Stale rootless apps):**
  - *Option A (Chosen):* Scan `uicache -l` in `device/finalize.sh` (independent of `$REGISTRATION_MARKER`, guarded by `[ ! -e /var/jb ] && [ ! -e /private/var/jb ]` and `[ ! -e "$reg_path" ]`) and unregister exact `/private/var/jb/Applications/*.app` or `/var/jb/Applications/*.app` paths via `uicache -u "/rootfs$reg_path"`, plus extend `l8roothide varclean` rules. Surgical, never touches App Store or stock apps, idempotent.
  - *Option B (Rejected):* Run `uicache -f` or wipe LaunchServices DB. Destructive and can break App Store / system registrations.
- **Bug 3 (`l8localauth` under RootHide):**
  - *Option A (Chosen):* Fix `$sec_dir/var/mobile/Library` ownership (`501:501 0755`) in `install_bootstrap.sh` and unconditionally in `finalize.sh` (outside the `T8020` skip), restart `coreauthd` in `finalize.sh` when `.liter8-localauth` is trusted, update `docs/USING_TWEAKS.md` and stale comment in `l8_acm.m`, and arm `.liter8-localauth` live. Preserves opt-in semantics for fresh installs while ensuring armed devices work cleanly.
  - *Option B (Rejected):* Auto-enable `.liter8-localauth` unconditionally during `finalize.sh`. Violates opt-in policy for users who do not want software passcode enabled.
- **Bug 4a (`l8boot`, `l8reboot`, `l8roothide` entitlements):**
  - *Option A (Chosen):* Add dedicated `.entitlements` plists (matching `37aee4f`'s minimal 4-entitlement set, plus `userspace-reboot` on `l8reboot`), update their `build.sh` verification assertions, and update `sshrd_provision.sh` readback checks.
  - *Option B (Rejected):* Grant `com.apple.private.security.no-sandbox`. Over-broad; `AppBundles` + `AppDataContainers` + `no-container` + `platform-application` is the minimal proven set.

## 3. File Ownership & Non-Overlapping Implementation Partition

To run implementation workers in parallel with zero file conflicts:

- **Worker A (Bug 1 + Bug 4b):**
  - Owns: `device/fetch_payloads.sh`, `device/setup_debugger.sh`, and host tests for those scripts.
  - Also deploys patched `Sileo.app/Sileo` live to the connected device and verifies Sileo launches cleanly without crashing.
- **Worker B (Bug 2 + Bug 3 — `finalize.sh`, `install_bootstrap.sh`, `l8_acm.m`, `USING_TWEAKS.md`):**
  - Owns: `device/finalize.sh` (adds Bug 1 `rh_verify_sileo_app` rpath check, Bug 2 orphan `/var/jb/Applications/*.app` cleanup in `--check` and apply, and Bug 3 `var/mobile/Library` ownership + `coreauthd` restart), `device/install_bootstrap.sh`, `device/localauthfix/l8_acm.m`, `docs/USING_TWEAKS.md`, and `Tests/provision-guards-tests.py`.
  - Also runs live Bug 2 cleanup (`uicache -u /rootfs/...`, residual cleanup, SpringBoard/lsd restart) and live Bug 3 recovery (`chown 501:501 $SEC/var/mobile/Library`, arm `.liter8-localauth`, restart `coreauthd`/`Preferences`, verify loaded in `SpringBoard`/`coreauthd`/`Preferences` with zero crashes and check `oslog` for any Seatbelt denial).
- **Worker C (Bug 4a + Bug 2 `l8roothide`):**
  - Owns: `device/boothelper/` (`l8boot.entitlements`, `build.sh`), `device/reboot/` (`l8reboot.entitlements`, `build.sh`), `device/roothide/` (`l8roothide.entitlements`, `l8roothide.c`, `build.sh`), `device/sshrd_provision.sh`, and `Tests/roothide-workflow-tests.py`.
  - Rebuilds `l8boot`, `l8reboot`, `l8roothide` via their `build.sh` scripts and verifies entitlements/slices/host unit tests.

*Note on live device serialization:* Workers A and B both interact with the live phone via `./tools/sshdev`. To avoid concurrent `SpringBoard`/`lsd` restarts colliding on device, Workers A, B, and C will make their **code changes + host tests** in parallel first, and then we will run the live device deployment and verification cleanly in order (Sileo deploy -> stale app cleanup -> localauth arm + `coreauthd`/`SpringBoard` restart -> full live verification sweep).

## 4. Verification Criteria

- **Host tests:** `Tests/provision-guards-tests.py`, `Tests/roothide-workflow-tests.py`, and `build.sh` self-tests for `l8boot`, `l8reboot`, `l8roothide` all pass with zero regressions.
- **Live device verification:**
  1. `Sileo.app/Sileo` on device has `@loader_path/.jbroot/usr/local/lib`, zero `/var/jb` rpaths, valid ad-hoc signature + 8 entitlements, and launches cleanly (`Sileo` process stays alive, zero new `Sileo-*.ips` crashes).
  2. `uicache -l` reports zero `/var/jb/Applications/` or `/private/var/jb/Applications/` entries, `TrollStore Lite` and `iGhostVT` are gone from `lsd` and `IconState.plist`, and App Store apps + `Sileo` + `RootHide` remain intact.
  3. `$SEC/var/mobile/Library` is `501:501 0755`, `$JB/.liter8-localauth` is `0:0 0644`, `coreauthd` and `SpringBoard` (and `Preferences` when launched) load `l8localauth.dylib` with zero crashes and no Seatbelt denials on `$SEC`.
  4. SSH (`dropbear`) remains healthy throughout.
