# Hybrid iOS 27 Round 7 — Sileo/Irisin-Installed Apps Quit on Launch (`sileo-apps-fix`)

- **Date:** 2026-12-19
- **Target:** iPhone XS Max (`iPhone11,6`, `d331pap`), iOS 27.2.1 (`24B156`) userland on iOS 18.7.12 (`22H390`) kernel, RootHide dual-container layout (`.jbroot-<HEX>` + AppGroup `.jbroot-<HEX>`). Exact randomized `.jbroot` hex and UUIDs redacted.
- **Scope:** Phase 1 read-only investigation. No source files or live device state were modified.

---

## 1. Executive Summary

Two distinct issues affect apps installed from Irisin (`wiki.qaq.irisin 5.1.11`) on RootHide mode:

1. **Systemic Root Cause (100% proven for `Patcher.app`, `Patcher.app/cctools/*`, `AutoPatches.dylib`, `AltList.framework`, and Irisin-installed tweaks):** Liter8's RootHide layout omits kernel R/W `dyldhook` and relies on `dpkg` `post-invoke` hooks (`etc/dpkg/dpkg.cfg.d/liter8-roothide-fixlinks` and `liter8-tweaksign`) to synthesize `@loader_path/.jbroot` relative symlinks, normalize internal absolute symlinks, and ad-hoc re-sign (`flags=0x2`) `flags=0x0` Mach-Os. **`irisin-install` unpacks `.deb` archives natively in Swift and completely bypasses `/usr/bin/dpkg` and `/etc/dpkg/dpkg.cfg.d/`** (confirming `docs/research/IRISIN_PACKAGE_MANAGER.md` §6.2 Gap 2 on live hardware). As a result, `Patcher` (`wiki.qaq.umbra.patcher 3.0-2`) aborts in `dyld` on launch across **8 crash reports** with `Library not loaded: @loader_path/.jbroot/usr/lib/libroothide.dylib`.
2. **`iCleaner Pro` (`com.exile90.icleanerpro 7.10.0`) does NOT link `@loader_path/.jbroot` and leaves zero `.ips` crash reports, zero `SplashBoard` snapshots, and zero `Saved Application State`.** It is `06755` (`-rwsr-sr-x`, `root:wheel`, `flags=0x0(none)`), calls `setuid(0)` + `setgid(0)` in `main()` (exiting `1` on failure before `UIApplicationMain`), and also ships `iCleanerProCrack.dylib` (`flags=0x0(none)`, owned `_installd:_installd`) plus un-normalized `.roothidepatch` symlinks. The exact runtime exit cause of `iCleaner` could not be observed directly in read-only Phase 1 (requires live `idevicesyslog` while tapping `iCleaner Pro`).

`RootHideConfig.plist` (`whitelistMode`) is **not** the cause: `lhook_extract_app_bundle()` only matches `/var/containers/Bundle/Application/<36-char-UUID>/*.app`, not `<jbroot>/Applications/*.app`, and `lhook_blacklist.h` exempts builtin JB apps.

---

## 2. Primary Live Evidence

### 2.1 `Patcher` (`wiki.qaq.umbra.patcher 3.0-2`) — Confirmed `DYLD / Library missing`

All 8 crash reports in `/rootfs/private/var/mobile/Library/Logs/CrashReporter/Patcher-2026-12-19-{212155,212155.000,212157,212157.000,213216,214429,215705,220916}.ips` fail identically:

- `exception`: `EXC_CRASH` / `SIGABRT`
- `termination`: `namespace: "DYLD"`, `code: 1`, `indicator: "Library missing"`
- `reasons`:
  ```text
  Library not loaded: @loader_path/.jbroot/usr/lib/libroothide.dylib
  Referenced from: .../Patcher.app/Patcher
  Reason: tried: '.../Applications/Patcher.app/.jbroot/usr/lib/libroothide.dylib' (no such file)
  ```
- Note: `Patcher` launched all the way into `dyld` despite `flags=0x0(none)` and `get-task-allow = true` (`com.apple.security.get-task-allow = true`), proving `DYLD` missing `.jbroot` — not `AMFI` flags — killed `Patcher`.
- `Patcher.app/SplashBoard/Snapshots/` contains 4 blank `3,457,048` B `.ktx` files (`Dec 19 21:21`).
- **Secondary failure behind `Patcher.app/.jbroot`:** `Patcher.app/cctools/{otool,install_name_tool,strings}` all have:
  - `LC_RPATH: @loader_path/.jbroot/usr/lib` (plus stale build-host `/Users/admin/Procursus/.../tapi//usr/lib`)
  - `LOAD: @loader_path/.jbroot/usr/lib/libvrootapi.dylib`
  - `LOAD: @rpath/libiosexec.1.dylib`, `LOAD: @rpath/libxar.1.dylib`
  - `Patcher.app/cctools/.jbroot` is also missing.

### 2.2 Sileo/`apt-get` vs Irisin/`irisin-install` Correlation (Smoking Gun)

Comparing `<jbroot>/var/log/apt/history.log` (stops at `2026-12-19 17:54:18`), `<jbroot>/var/lib/dpkg/info/*.list`, and `.jbroot` symlinks:

| Package / Path | Installer | Timestamp | `.jbroot` symlink | `ldid` flags |
| --- | --- | --- | --- | --- |
| `RootHide.app`, `Sileo.app` | Liter8 `finalize.sh` | Jan 1 1970 | `HAS_JBROOT` (`../../.jbroot`) | `0x2(adhoc)` |
| `TrollStoreLite.app` (`2.1.1-2`) | Sileo / `apt-get` | Dec 18 11:07 | `HAS_JBROOT` (`../../.jbroot`) | `0x0(none)` |
| `iGhostVT.app` (`1.7.3-464`) | Sileo / `apt-get` | Dec 18 13:52 | `HAS_JBROOT` (`../../.jbroot`) | `0x2(adhoc)` |
| `irisin.app` (`5.1.11`) | Sileo / `apt-get` | Dec 19 17:53 | `HAS_JBROOT` (`../../.jbroot`, `Frameworks/.jbroot`) | `0x2(adhoc)` |
| `com.roothide.patchloader` (`0.0.8`) | Irisin (not in `apt/history.log`) | Dec 19 21:14 | `usr/lib/DynamicPatches/.jbroot` **MISSING** | `roothidepatch.dylib`, `AutoPatches.dylib`: `0x0(none)` |
| `preferenceloader` (`2.2.8`) | Irisin | Dec 19 21:14 | `TweakInject/.jbroot` pre-existed | `PreferenceLoader.dylib`: `0x0(none)` |
| `com.exile90.icleanerpro` (`7.10.0`) | Irisin | Dec 19 21:19 | `Applications/iCleaner.app/.jbroot` **MISSING** | `iCleaner`: `0x0(none)` (`06755`); `iCleanerProCrack.dylib`: `0x0(none)` (`_installd:_installd`) |
| `wiki.qaq.umbra.patcher` (`3.0-2`) | Irisin | Dec 19 21:21 | `Patcher.app/.jbroot` & `cctools/.jbroot` **MISSING** | `Patcher`: `0x0(none)`; `cctools/*`: `0x2(adhoc)` |
| `com.opa334.altlist` | Irisin | Dec 19 22:27 | `Library/Frameworks/AltList.framework/.jbroot` **MISSING** | *(not checked)* |
| `com.bvn.speedads2k26.r2` (`1.2.0k`) | Irisin | Dec 19 22:27 | `TweakInject/.jbroot` pre-existed | `SpeedAds2k26.dylib`: `0x0(none)` |

*(Note: `var/lib/dpkg/status` mtime is `Dec 19 22:27`, confirming `irisin-install` updated dpkg status natively without running `apt-get` or `etc/dpkg/dpkg.cfg.d/{liter8-roothide-fixlinks,liter8-tweaksign}`.)*

Un-normalized absolute symlinks left behind by Irisin + `com.roothide.patchloader`:
- `Applications/iCleaner.app/iCleaner.roothidepatch -> /usr/lib/DynamicPatches/AutoPatches.dylib`
- `Applications/iCleaner.app/iCleaner_launcher.roothidepatch -> /usr/lib/DynamicPatches/AutoPatches.dylib`
- `usr/lib/TweakInject/iCleanerProCrack.dylib.roothidepatch -> /usr/lib/DynamicPatches/AutoPatches.dylib`
- `usr/lib/TweakInject/SpeedAds2k26.dylib.roothidepatch -> /usr/lib/DynamicPatches/AutoPatches.dylib`

`usr/lib/DynamicPatches/AutoPatches.dylib` (fat `arm64` + `arm64e`) and `usr/lib/roothidepatch.dylib` both `LOAD @loader_path/.jbroot/usr/lib/libroothide.dylib` and are `flags=0x0(none)`.

### 2.3 `iCleaner Pro` (`com.exile90.icleanerpro 7.10.0`) — Distinct State (Unverified Exact Exit)

Verified statically and on device:
- Registered in `uicache -l`: `com.ivanobilenchi.icleaner : .../Applications/iCleaner.app`.
- Main binary (`2,312,096` B, thin `arm64`, `LC_VERSION_MIN_IPHONEOS 9.0 / sdk 15.5`, `flags=0x200085`):
  - Only non-system `LC_LOAD_DYLIB`: `/usr/lib/libMobileGestalt.dylib` (no `@loader_path/.jbroot`).
  - Mode **`-rwsr-sr-x` (`06755`, `root:wheel`, `S_ISUID | S_ISGID`)**, set by `com.exile90.icleanerpro.postinst`.
  - CodeDirectory: `flags=0x0(none)`.
  - Entitlements include `platform-application`, `no-sandbox`, `no-container`, `container-required=false`, `persona-mgmt`, `container-manager`, `MobileContainerManager.allowed`, `disk-device-access`, `storage-exempt.heritable`, `storage.AppBundles`, `storage.AppDataContainers`, `files.absolute-path.read-write=["/"]`, `tcc.allow=["kTCCServiceUserTracking"]`, `iokit-user-client-class`.
  - `Info.plist`: no `UIApplicationSceneManifest`, `MinimumOSVersion=4.0`, `DTPlatformVersion=15.5`, `LaunchScreen.storyboardc` present.
  - Disassembly of `LC_MAIN` (`0x1000797dc`):
    1. Checks `NSFoundationVersionNumber >= 1240.1` (passes on iOS 27); otherwise writes `"This executable is not meant to be run on the current iOS version, aborting...\n"` and calls `exit(1)`.
    2. Calls `dlopen("/usr/lib/libjailbreak.dylib", 1)` (skips if NULL; absent on Liter8).
    3. Calls `setuid(0)` (`0x100079858`) and `setgid(0)` (`0x100079860`); if either returns non-zero, writes `"Failed to gain root privileges, aborting...\n"` and calls `exit(1)`.
    4. Calls `0x10003e928` then `UIApplicationMain`.
- `/private/var` mount options: `(apfs, local, nodev, journaled, noatime)` — `nosuid` is **not** set.
- `KernelExecSetuidResolver.swift:628-685` handles both `VSUID` (`bit 11`) and `VSGID` (`bit 10`), so `06755` is supported in the kernel shim.
- `device/launchdhook/lhook.c:1094` sets `target_denied = 1` on `S_ISUID | S_ISGID` binaries (`iCleaner` is intentionally not injected by `lhook`, including `iCleanerProCrack.dylib`). **Do not weaken this guard.**
- Crash/UI state:
  - **0** `iCleaner`/`icleaner` `.ips` files in `/rootfs/private/var/mobile/Library/Logs/CrashReporter/` and `/rootfs/Library/Logs/CrashReporter/`.
  - **Absent** from `<jbroot>/var/mobile/Library/SplashBoard/Snapshots/` and `Saved Application State/` and `Preferences/`.
  - Note: `sudo` (`04755`, `flags=0x2(adhoc)`) succeeds as root and prompts for password as `mobile` (`sudo: a password is required`).
- **Unverified (exact failure trigger):** Because Phase 1 remained read-only (did not launch `iCleaner.app` on device), the exact reason `iCleaner` exits with zero `.ips` and zero `SplashBoard` snapshot is **not yet directly captured**. Leading concrete hypotheses:
  1. `RunningBoard`/`launchd` spawn or `setuid(0)`/`setgid(0)` failure (`exit(1)` with `"Failed to gain root privileges, aborting..."`) when launching a `06755` `flags=0x0(none)` GUI app from `SpringBoard` (note `Sileo`/`RootHide`/`TrollStoreLite`/`iGhostVT` are all `0755`, not `06755`).
  2. `AMFI`/`RunningBoard` rejecting `posix_spawn` on one of `iCleaner`'s `flags=0x0(none)` / entitlement keys before snapshot creation.
  3. An early `_exit(0/1)` inside `iCleaner`'s `0x10003e928` / `ICAppDelegate` (e.g., `0x100068934`/`0x100068964`/`0x1000689b8`) after `setuid(0)` succeeds.
- **Smallest discriminating test:** Capture `idevicesyslog` (filtering `iCleaner|icleaner|RunningBoard|SpringBoard|AMFI|kernel`) while tapping `iCleaner Pro` once on SpringBoard.

### 2.4 Configuration & Secondary Observations

- **Two `RootHideConfig.plist` files exist on live device:**
  - `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist` (`Dec 19 19:41`, `0644 mobile:mobile`) — read by `lhook_blacklist.h:30`; contains only `appconfig: { com.lemon.lvoverseas: true }` (no `settings.whitelistMode`).
  - `<jbroot>/var/mobile/Library/Preferences/com.roothide.RootHideConfig.plist` (`Dec 19 19:37`, `0644 root:mobile`) — contains `settings.whitelistMode = true` (unused by `lhook_blacklist.h`).
- **`roothideinit.dylib` / `patchloader` check:** `/var/jb`, `/private/var/jb`, `/rootfs/var/jb`, and `/rootfs/private/var/jb` are all physically absent on disk (clean RootHide invariant). Inside Procursus shells, `roothideinit.dylib` virtualizes `readlink <jbroot>` as `-> /`.
- **`wiki.qaq.irisind` status:** `launchctl list` shows `- 0 wiki.qaq.irisind` (registered on demand).
- **Bundle ID drift:** `device/launchdhook/lhook_blacklist.h:110` and `device/roothidehooks/l8roothidehooks.m:261` exempt/hide `"com.roothide.patcher"`, omitting the rebranded `"wiki.qaq.umbra.patcher"`. (Inside `.jbroot`, path matching still covers `Applications/Patcher.app`, so this is low-impact.)
- **Existing `tweaksign.sh` scope gap:** `device/tweaksign/tweaksign.sh:240-266` re-signs `TweakInject/*.dylib`, `ellekit/*.dylib`, `libellekit.dylib`, and `PreferenceBundles/*`, but skips `usr/lib/DynamicPatches/*.dylib` (`AutoPatches.dylib`) and `usr/lib/roothidepatch.dylib`.
- **Root-ownership note:** `usr/lib/TweakInject/iCleanerProCrack.dylib` and `.plist` are owned `_installd:_installd` (and `iCleanerProCrack.dylib.roothidepatch` is `root:_installd`), from the third-party `.deb` archive.

---

## 3. Phase 2 Fix Plan (Owning Layer + Fresh-Install Integration)

### 3.1 Primary Architectural Fix — Run `roothide-fixlinks` + `tweaksign` on Irisin Package Installs

`irisin-install` is an upstream closed-build binary (`device/irisin.pin`) that bypasses `/etc/dpkg/dpkg.cfg.d/`. Do **not** weaken `lhook`, `AMFI`, or `setuid` guards, and do **not** add hardcoded `.jbroot` links per app. Instead, close the gap at the owning host/device provisioning layer:

1. **Extend `device/tweaksign/roothide-fixlinks.sh` and `device/tweaksign/tweaksign.sh`:**
   - `roothide-fixlinks.sh` already discovers every Mach-O directory (including `Patcher.app`, `Patcher.app/cctools`, `iCleaner.app`, `usr/lib/DynamicPatches`, `Library/Frameworks/AltList.framework`) and normalizes absolute symlinks (`*.roothidepatch -> /usr/lib/DynamicPatches/AutoPatches.dylib`). Keep its fail-closed traversal and `/var/jb` checks intact.
   - Extend `tweaksign.sh` (RootHide branch, lines 248–266) to also re-sign `flags=0x0` Mach-Os in `$JBROOT/usr/lib/DynamicPatches/*.dylib` and `$JBROOT/usr/lib/roothidepatch.dylib` (preserving existing entitlements/identifiers/modes via `process_macho`, keeping `flags=0x2` files byte-identical). Decide carefully before touching `Applications/*.app/*` (must preserve `04755`/`06755` and `giveMeRoot` — `tweaksign.sh` already guards setuid/setgid preservation, or leave apps to package install unless proven required).
2. **Automatic on-device post-install trigger for Irisin (fresh installs + upgrades):**
   - **Preferred (minimal, zero-daemon-bloat, zero-kernel-hack):** Extend `device/photoforce/pfwatch.m` (already running supervised under `com.jbboot` every 2s, or add a tiny RootHide-only `watch` / `LaunchDaemon` using `launchd` `WatchPaths`!) with `WatchPaths` / `stat` monitoring of `<jbroot>/var/lib/dpkg/status` (and/or `<jbroot>/var/lib/dpkg/triggers/File` — remember both updated at `21:14`, `21:19`, `21:21`, `22:27`!).
   - Whenever `dpkg/status`'s `(dev, ino, size, mtime)` changes relative to a root-owned stamp file (e.g., `<jbroot>/var/lib/liter8-fixlinks.stamp`), wait briefly until `<jbroot>/var/lib/dpkg/lock` is unlocked (`flock`/non-blocking check, so we never race an active `irisin-install` extraction), then execute `<jbroot>/usr/libexec/liter8/roothide-fixlinks` followed by `<jbroot>/usr/libexec/liter8/tweaksign` with `DISABLE_TWEAKS=1`, and update the stamp atomically only on success.
   - **Safety invariants:** RootHide-only (or `tweaksign`-only in rootless if needed); strictly fail-soft so `pfwatch` / `com.jbboot` never exits or blocks `PosterBoard`/reboot duties; runs as `root` with sanitized `env`, `O_NOFOLLOW`/trust checks matching `pfwatch_reboot.h` (`uid 0`, non-group/world-writable, regular file, not symlink); also invoked once at `l8boot` boot time (post-mount, fail-soft) so any package left un-fixed across reboot is repaired on startup.
   - *(Alternative upstream fix to file/evaluate later: ask/patch `Lakr233/Irisin` `PackageTransaction` to invoke `/etc/dpkg/dpkg.cfg.d/` `post-invoke` hooks, or add a Liter8 `post-invoke` hook shim if upstream supports it.)*
3. **Immediate one-shot live remediation after Phase 2 go-ahead:**
   - Run `<jbroot>/usr/libexec/liter8/roothide-fixlinks` and `<jbroot>/usr/libexec/liter8/tweaksign` on device (verifying `Patcher.app/.jbroot`, `Patcher.app/cctools/.jbroot`, `usr/lib/DynamicPatches/.jbroot`, `AltList.framework/.jbroot`, normalized `*.roothidepatch` links, and `flags=0x2` on `PreferenceLoader.dylib`, `SpeedAds2k26.dylib`, `iCleanerProCrack.dylib`, `AutoPatches.dylib`, `roothidepatch.dylib`), then test launching `Patcher.app` (and `cctools`)!
   - Also check `device/launchdhook/lhook_blacklist.h` and `device/roothidehooks/l8roothidehooks.m` for `"wiki.qaq.umbra.patcher"` alongside `"com.roothide.patcher"`.
4. **Investigate `iCleaner Pro` with live syslog before fixing it:**
   - Run the discriminating `idevicesyslog` tap test on `iCleaner Pro` before proposing any `iCleaner` fix. If `RunningBoard`/`launchd` denies `06755` `flags=0x0` execution, check whether `flags=0x2` alone fixes it or whether `iCleaner` requires a distinct launchd/spawn diagnosis (do **not** weaken `lhook.c:1094` or kernel `exec_handle_sugid` blindly).

### 3.2 Files to Edit in Phase 2 (Pending Go-Ahead & `iCleaner` Syslog Test)

| File | Change |
| --- | --- |
| `device/tweaksign/tweaksign.sh` | In RootHide mode, include `usr/lib/DynamicPatches/*.dylib` and `usr/lib/roothidepatch.dylib` in `process_macho` (preserving identifier, entitlements, and modes). |
| `device/tweaksign/roothide-fixlinks.sh` | Verify `Pass 1`/`Pass 2` on synthetic `Patcher.app` + `cctools` + `DynamicPatches` + `*.roothidepatch` + `AltList.framework` fixtures (no weakening of checks). |
| `device/photoforce/` (or dedicated `LaunchDaemon` plist via `device/finalize.sh` + `device/boothelper/l8boot.c`) | RootHide-only `dpkg/status` change watcher (checking lock & `uid 0` non-symlink trust) that invokes `roothide-fixlinks` then `tweaksign` with `DISABLE_TWEAKS=1` after Irisin installs. |
| `device/launchdhook/lhook_blacklist.h` & `device/roothidehooks/l8roothidehooks.m` | Add `"wiki.qaq.umbra.patcher"` alongside `"com.roothide.patcher"` (optional hygiene). |
| `device/finalize.sh` | Deploy updated `tweaksign.sh` / watcher (`--check` verifies stamp/hook/watcher state on fresh installs and re-provisions); run `roothide-fixlinks` + `tweaksign` as already done at lines 1402–1407. |
| `Tests/roothide-fixlinks-tests.py` & `Tests/provision-guards-tests.py` | Regression tests covering `Patcher.app` + `cctools`, `DynamicPatches/*.dylib`, `AltList.framework`, absolute `*.roothidepatch` normalization, `tweaksign` on `DynamicPatches`/`roothidepatch.dylib`, and lock-safe/symlink-safe `dpkg/status` watcher behavior. |

---

## 4. Open / Unverified Items

- Exact live runtime exit reason of `iCleaner Pro` (`06755`, `flags=0x0(none)`, no `.ips`, no `SplashBoard` snapshot) — needs `idevicesyslog` capture during a tap on SpringBoard.
- Whether `Patcher.app` (`wiki.qaq.umbra.patcher 3.0-2`) launches cleanly once `Patcher.app/.jbroot`, `cctools/.jbroot`, and `flags=0x2` are applied (and whether `get-task-allow` causes any issue on a cold/subsequent path).
- Whether `SpeedAds2k26.dylib` (`com.apple.UIKit` filter, currently `flags=0x0`) and `AltList.framework` load properly once `tweaksign` + `roothide-fixlinks` run, and whether any `22H390` PPL `MSHookFunction` constraint affects `SpeedAds2k26` / `AutoPatches` / `iCleanerProCrack`. (Note: `SpeedAds2k26.plist` filters `com.apple.UIKit` — re-signing it to `flags=0x2` could cause it to suddenly start loading into apps and `SpringBoard` on next launch if it wasn't loading before! Verify before/after carefully!)
- Also note: the two `RootHideConfig.plist` paths (`RootHide/RootHideConfig.plist` vs `Preferences/com.roothide.RootHideConfig.plist`) differ on live device; confirm with `@coordinator` whether that was intentional.
