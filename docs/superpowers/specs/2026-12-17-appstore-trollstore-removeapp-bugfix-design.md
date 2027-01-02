# Liter8 Bugfix Design Spec: App Store, TrollStore Lite Icon Rebuild, SpringBoard Remove App, and Audit Fixes

Date: 2026-12-17
Target baseline: `main` (`79f2454`)
Primary hardware under test: iPhone XS Max (`iPhone11,6` / `d331pap`, iOS `18.7.12` / `22H390`, `--with-sep`)
Compatibility targets: iPhone 11 (`iPhone12,1` / `n104ap`, iOS 27 SEP-less) and `--with-sep` (`22H390`)

## 1. Intent and Goals

Fix three user-reported regressions on `22H390` (`--with-sep`) plus six concrete defects discovered during live device and codebase audit, with permanent wiring into Liter8's build, provisioning, finalization, and host test suites:

1. **Bug 1 (App Store download does nothing):** Unblock `IXAppInstallCoordinator` persona resolution in `appstored`, `installcoordinationd`, and `installd`, and fix `coreauthd` sandbox visibility for `l8_passcode_store`.
2. **Bug 2 (TrollStore Lite "Rebuild Icon Cache" drops Sileo / `/var/jb/Applications` apps):** Add a PPL-safe `l8lsrebuild.dylib` TweakInject shim scoped to `trollstorehelper` and `TrollStoreLite` that synchronously re-registers non-colliding `/var/jb/Applications/*.app` bundles after LaunchServices database rebuilds.
3. **Bug 3 (SpringBoard 3D Touch -> "Remove App" shows nothing):** Resolved by the same `l8persona` activation and early-boot daemon restart fix (`installcoordinationd` + `installd`).
4. **Audit Bugs 4-9:** Fix `pfwatch`/`pfruntimeprobe` Mach port leak, infinite log flood, and PID wraparound; fix missing APT `03sandbox.conf`; gate `lhook` non-PID-1 marker logging on `.lhook_debug` and deny `logd_helper`; fix `sshrd_provision.sh` selective `wifi`/`keychain` cross-contamination and System binary SHA-256 verification; fix `ls -ln` `@` xattr stripping in `finalize.sh` and `sshrd_provision.sh`; and fix `l8sepbag` CLI flag handling.

## 2. Constraints and Non-Goals

- **PPL/TXM safety (`22H390` and iOS 27):** All runtime hooks MUST use Objective-C `method_setImplementation` (with selector arity and type-encoding guards) or `__DATA,__interpose`. Never use inline code patching (`MSHookFunction`).
- **Fail-closed and stock pass-through:** Every tweak remains dormant without its root-owned regular-file marker under `/private/var/jb/.liter8-*` and preserves stock behavior when disabled or when native conditions succeed.
- **No System-volume mutations on live device:** Live deployment during this session modifies only Data-volume paths under `/var/jb` (and cleans up `/var/root/--help` and oversized `/var/mobile/pfwatch.log` if safe). System-volume binary updates (`l8boot`, `pfwatch`, `lhook`) are built and wired into `sshrd_provision.sh` for the next SSHRD provision.
- **No regressions:** Preserve domestic software passcode (`l8localauth`), `--with-sep` live SEP/Keychain/iCloud/activation, Sileo (`/Applications/Sileo.app`), Dropbear SSH, and iPhone 11 / iOS 27 (`n104ap`) compatibility.
- **Privacy:** Never record personal or device identifiers in code, docs, tests, or logs.

## 3. Root Causes and Selected Approaches

### 3.1 Bugs 1 & 3: Persona Resolution in `appstored`, `installcoordinationd`, and `installd`

- **Proven root cause:** On `22H390` (`--with-sep`), `/private/var/keybags/persona.kb` contains only System (`99`) and Default (`199`) personas, with no `UserManagement` Personal persona (`type 0`). Both `appstored` (in-process via `InstalledContentLibrary.framework` during App Store Get) and `installcoordinationd` (during SpringBoard "Remove App") abort in `-[IXApplicationIdentity resolvePersonaWithError:]` -> `-[MIAppIdentity resolvePersonaWithError:]` with `IXErrorDomain Code=56` / `MIInstallerErrorDomain Code=191`.
- **Three missing links in Liter8:**
  1. `device/personafix/l8persona.plist` lists only `installd` and `installcoordinationd`, omitting `appstored` (plus `storekitd` and `managedappdistributiond`).
  2. `device/finalize.sh` never arms `/private/var/jb/.liter8-persona` (needed on both `--with-sep` and SEP-less boots).
  3. `device/boothelper/l8boot.c` (`restart_opted_in_daemons()`) and `device/finalize.sh` do not restart early-boot `installd`, `installcoordinationd`, and `appstored` after `/var/jb/.lhook_enabled` is created.
- **Design:**
  - Add `appstored` to `device/personafix/l8persona.plist` (`Executables`: `installd`, `installcoordinationd`, `appstored`). Keep `l8persona.m`'s fail-closed marker check, `B@:^@` encoding guard, and `!ok && no_personal_persona() && persona_is_substitutable(...)` predicate unchanged.
  - Add `L8BOOT_PERSONA_MARKER` (`/private/var/jb/.liter8-persona`) to `device/boothelper/l8boot.c` and restart `installd`, `installcoordinationd`, and `appstored` when armed; rebuild `device/boothelper/l8boot` and extend `Tests/l8boot-tests.py`.
  - Update `device/finalize.sh` (outside `if (( WITH_SEP ))`) to verify `l8persona.{dylib,plist}`, arm `/private/var/jb/.liter8-persona` (`0644 root:wheel`), and restart `installd`, `installcoordinationd`, and `appstored` when injection is enabled.

### 3.2 Bug 1b: `coreauthd` Sandbox Denial on `com.liter8.passcode.db`

- **Proven root cause:** `coreauthd` runs under `temporary-sandbox`, and `lhook.c` issues `com.apple.app-sandbox.read` only for `/private/var/jb`. Reading `/var/mobile/Library/Preferences/com.liter8.passcode.db` in `l8_passcode_store.c` fails with `EPERM`, causing `l8_passcode_store_is_set()` to return `NO` inside `coreauthd`.
- **Design:**
  - Change the primary store path in `device/localauthfix/l8_passcode_store.c` to `/private/var/jb/var/mobile/Library/Preferences/com.liter8.passcode.db` (inside `/private/var/jb`, readable by `coreauthd` via `lhook`'s sandbox extension, and writable by `SpringBoard` and `Preferences` as `mobile` `uid 501`).
  - Ensure parent directories are created (`0755`, owned by `501:501` when created by root on device) on write.
  - Preserve backwards compatibility: on read, if the primary path returns `ENOENT`, fall back to reading `/var/mobile/Library/Preferences/com.liter8.passcode.db` (legacy path), and on `l8_passcode_store_clear()`, unlink both paths if present.
  - Rebuild `device/localauthfix/l8localauth.dylib` and verify with `device/localauthfix/build.sh --host-test-only`.

### 3.3 Bug 2: TrollStore Lite "Rebuild Icon Cache" Dropping `/var/jb/Applications/*.app`

- **Proven root cause:** `trollstorehelper refresh-all` invokes `-[LSApplicationWorkspace _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES]`, wiping LaunchServices and dropping `/var/jb/Applications/*.app`, then only re-registers MCM container apps in `/var/containers/Bundle/Application`. Compounding this, `uicache27 -a` wipes LaunchServices instead of scanning `/var/jb/Applications`.
- **Approaches considered:**
  - *Inline-hooking `lsd` (Dopamine style):* Rejected; violates PPL/TXM safety (`MSHookFunction`) and `lsd` starts before `.lhook_enabled`.
  - *Replacing `uicache27` externally:* Requires upstream GitHub release maintenance and still does not protect Havoc's stock `com.opa334.trollstorelite`.
  - *Selected approach:* Add a small, PPL-safe TweakInject shim `device/lsrebuildfix/l8lsrebuild.dylib` + `l8lsrebuild.plist` scoped strictly to `Executables = ("trollstorehelper", "TrollStoreLite")`, gated by `/private/var/jb/.liter8-lsrebuild`. It swizzles `-[LSApplicationWorkspace _LSPrivateRebuildApplicationDatabasesForSystemApps:internal:user:]` via `method_setImplementation` (guarded on 5 arguments and `B@:BBB` / `c@:ccc` encoding). After `orig(...)` returns, under a re-entrancy guard, it scans `/Applications/*.app` to build a set of System `CFBundleIdentifier`s (so System `/Applications/Sileo.app` is never shadowed by `/var/jb/Applications/Sileo.app`), then enumerates `/var/jb/Applications/*.app` and synchronously `posix_spawn` + `waitpid` runs `/var/jb/usr/bin/uicache -p <bundlePath>` for each non-colliding `.app` bundle before returning.
- **Pipeline wiring:**
  - Add `device/lsrebuildfix/{l8lsrebuild.m,l8lsrebuild.plist,build.sh}` with a host self-test (`--host-test-only`) covering marker off, marker on, re-entrancy guard, and System bundle-ID collision skipping.
  - Build `l8lsrebuild.dylib` in `device/fetch_payloads.sh`, stage/verify it in `device/sshrd_provision.sh` (`TWEAK_SET` + `set_aside_tweak_markers` for `.liter8-lsrebuild`), and verify/arm `.liter8-lsrebuild` in `device/finalize.sh`.

### 3.4 Audit Fixes (Bugs 4-9)

1. **`pfwatch` / `pfruntimeprobe` (`device/photoforce/`):**
   - Deallocate `task` via `mach_port_deallocate(mach_task_self(), task)` on every return path in `pfruntimeprobe.m`.
   - In `pfwatch.m`, fix `posterboard_pid()` to track active PID without monotonic `highest_seen` wraparound lockout, add exponential backoff up to 60s on repeated failure, suppress identical consecutive error log lines, and cap/truncate `kWatchLog` when exceeding 256 KB.
   - Rebuild `pfwatch` and `pfruntimeprobe`.
2. **APT Sandbox Config (`device/install_bootstrap.sh`):**
   - Write `/mnt2/jb/etc/apt/apt.conf.d/03sandbox.conf` with `APT::Sandbox::User "root";` (`0644 root:wheel`), verify it in `--check`, and ensure `archives/partial` is `501:501` `0755`.
3. **`lhook` Logging & `logd_helper` (`device/launchdhook/`):**
   - Gate `try_write_marker()` for non-PID-1 processes on `file_exists(kDebugFile)` so sandboxed extensions do not spam `dmesg` or create uncapped multi-UID logs in normal operation; keep PID 1 proof-of-load unconditional.
   - Add `logd_helper` to `kDefaultDeny` in `lhook.c` and to `lhook.deny`. Rebuild `lhook`.
4. **`sshrd_provision.sh` Hardening:**
   - Refuse/skip selective `wifi` when `/mnt1/usr/lib/.liter8-keychain` is present; in selective `keychain`, unconditionally call `retire_wifi_library` if any `l8wifi` artifact exists.
   - Add SHA-256 verification for `l8keychain.dylib`, `l8trustd.dylib`, `jbboot.sh`, `personaalloc`, `pfwatch`, and `pfruntimeprobe`.
5. **`ls -ln` `@` Extended-Attribute Suffix (`device/finalize.sh`, `device/sshrd_provision.sh`):**
   - Update all 7 `${...[.+]}` occurrences to `${...[.+@]}`.
6. **`l8sepbag` CLI Flag Handling (`device/sepctkd/l8sepbag.c`):**
   - Handle `-h`/`--help` (exit 0) and reject unknown `-*` arguments or `argc > 2` (exit 2) instead of creating a keybag at `--help`. Rebuild `l8sepbag`.

## 4. Verification Plan

- **Host builds & unit tests:**
  - `device/personafix/build.sh --host-test-only`
  - `device/localauthfix/build.sh --host-test-only`
  - `device/lsrebuildfix/build.sh --host-test-only`
  - `device/boothelper/build.sh` + `python3 Tests/l8boot-tests.py`
  - `device/photoforce/build.sh`, `device/launchdhook/build.sh`, `device/sepctkd/build.sh`
  - `make test` and Python workflow/integration tests (`Tests/python-workflow-tests.py`, etc.)
- **Live hardware verification (Data volume `/var/jb` only on `iPhone11,6` / `22H390`):**
  - Deploy updated `l8persona.{dylib,plist}`, `l8localauth.dylib`, `l8lsrebuild.{dylib,plist}`, `/var/jb/etc/apt/apt.conf.d/03sandbox.conf`, `/var/jb/etc/lhook.deny` (`logd_helper`), `/var/jb/usr/bin/l8sepbag`, `/var/jb/usr/bin/pfwatch`, `/var/jb/usr/bin/pfruntimeprobe`.
  - Arm `/private/var/jb/.liter8-persona` and `/private/var/jb/.liter8-lsrebuild` (`0644 root:wheel`), fix `/var/jb/var/cache/apt/archives/partial` ownership, clean `/var/root/--help`.
  - Restart `installd`, `installcoordinationd`, `appstored`, `coreauthd`, `akd` and verify `l8persona` loads and resolves persona without `IXErrorDomain Code=56`.
  - Run `trollstorehelper refresh-all` (or equivalent live verification) and confirm `TrollStoreLite.app` and `iGhostVT.app` remain registered alongside System `/Applications/Sileo.app`.
  - Verify `l8localauth` in `coreauthd` has zero sandbox denials on passcode DB read.
  - Verify `apt-config dump | grep Sandbox` shows `root` and `archives/partial` stays `501:501`.
  - Verify zero new crash reports in `/var/mobile/Library/Logs/CrashReporter` and `/Library/Logs/CrashReporter`.
