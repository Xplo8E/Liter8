# Liter8 RootHide Mode — Phase 2 Completion Design Spec

- **Date:** 2026-12-17
- **Builds on:** [`2026-12-17-roothide-mode-design.md`](2026-12-17-roothide-mode-design.md) (merged in `d5a2cf0`, current `main` `9651ce0`)
- **Primary Sources Verified via `gh api` & Offline `.deb` Inspection:**
  - `roothide/libroothide` (`init.c`)
  - `roothide/Dopamine-roothide` (`DOBootstrapper.m`, `BaseBin/systemhook/src/roothider_main.c`, `BaseBin/libroothider/src/{blacklist.m,common.h,common.m}`, `BaseBin/roothidehooks/src/{springboard.x,lsd.x,common.m}`)
  - `roothide/RootHideManagerApp` (`AppDelegate.m`, `BlacklistViewController.m`, `SettingViewController.m`, `main.m`, `VarCleanRules.json`)
  - Pinned `.deb` binary inspection: `com.roothide.manager` `1.4.0` (`roothideapp.deb`, SHA-256 `51c2b92260921908bd281bc06285196a2ae73e4d51258fe5f2db10dd5d21dca7`) and `com.roothide.patcher` `2.1.4-1+debug` (SHA-256 `40b9aaddd4bd3a294337cc7694c57dbd3496714c3871c6c1c4646c72abc1ee86`)
- **Verification Boundary:** All host/SDK unit, static, and mocked-SSH tests are runnable on macOS. All on-device RootHide execution on A13 iOS 27 TXM (`n104ap`) and A12 iOS 18.7.12 PPL (`22H390`) remains **hardware-unverified** until validated on physical hardware.

---

## 1. Remaining Gaps Closed in Phase 2

1. **Canonical `roothideinit.dylib` Preload in `lhook.c` (Critical Correctness Fix):**
   - `roothide/libroothide/init.c` runs `dladdr(&bootstrap, &di)`, strips `/usr/lib/roothideinit.dylib`, takes `basename_r()`, and asserts `is_jbroot_name(bname)` (`SIGABRT` on failure).
   - If `TweakLoader.dylib` triggers `libroothide.dylib` -> `roothideinit.dylib` through `@loader_path/.jbroot/...`, dyld may keep `/.jbroot/` in `dli_fname` and fail the assertion.
   - Fix: In RootHide mode (`is_roothide == 1`), `liter8_load_tweaks()` calls `dlopen("<jbroot>/usr/lib/roothideinit.dylib", RTLD_NOW | RTLD_GLOBAL)` using the canonical `.jbroot-<16HEX>` path before `dlopen("<jbroot>/usr/lib/TweakLoader.dylib", ...)` (matching upstream `roothider_main.c:629`).

2. **Upstream Dual-Container `AppGroup` `/var` Layout + Writable Seatbelt Grant:**
   - Relocate `<jbroot>/var` and `<jbroot>/tmp` into `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>/var` (matching `DOBootstrapper.m:1109-1124`), keeping single-container fallback compatibility on existing trees:
     - `<jbroot>/private/var -> /private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>/var`
     - `<jbroot>/var -> private/var`
     - `<jbroot>/tmp -> var/tmp`
     - `<secondary>/.jbroot -> /private/var/containers/Bundle/Application/.jbroot-<16HEX>`
     - `<secondary>/.thebootstrapped` (`"5"`, `0644 0:0`)
   - Extend `device/common/l8_jbroot.h` with `l8_jbroot_secondary_path()` and `l8_jbroot_discover_secondary()` (fail-closed `EEXIST` on mismatched/duplicate `.jbroot-*` in AppGroup).
   - Extend `device/launchdhook/lhook.c` with a 3rd Seatbelt grant (`LITER8_SANDBOX_DATA_RW_TOKEN=` / `com.apple.app-sandbox.read-write`) issued only in RootHide mode for `<secondary>` (or `<jbroot>/var` single-container fallback), saved and scrubbed like existing grants.
   - Extend `device/launchdhook/lhook.c` to honor Choicy `_SafeMode=1` / `_MSSafeMode=1` / `<jbroot>/.safe_mode` (suppressing `TweakLoader.dylib` and stripping safe-mode env vars) and `CFFIXED_USER_HOME` / `cwd` redirection for binaries executing from inside `<jbroot>` (matching `roothider_main.c:76-173`).
   - Update `device/roothide_fixlinks.py` and `device/tweaksign/roothide-fixlinks.sh` to recognize the exact same-`jbrand` AppGroup bridge symlinks while continuing to fail closed on foreign `.jbroot-*` targets and `/var/jb` leaks.

3. **Upstream `RootHideConfig.plist` + Whitelist Mode + `lhookctl` Parity:**
   - Extend pure-C99 `device/launchdhook/lhook_blacklist.h` (zero Foundation) to parse `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist` (both XML and `bplist00`) alongside `<jbroot>/etc/roothide.blacklist`:
     - Supports `blacklistDisabled` (`bool`), `settings.whitelistMode` (`bool`), and `appconfig` (`{CFBundleIdentifier: bool}`).
     - Builtin jailbreak apps (`org.coolstar.SileoStore`, `com.roothide.manager`, `com.roothide.patcher`, `xyz.willy.Zebra`, `com.opa334.TrollStore`, `com.opa334.TrollStoreLite`) are never blacklisted by whitelist mode.
     - Exposes `lhook_is_bundle_id_blacklisted(bundle_id, jbroot)` and `lhook_blacklist_policy_summary(jbroot, ...)` for `l8roothidehooks`, `lhookctl`, and `l8roothide`.
   - Extend `device/launchdhook/lhookctl.c` with `lhookctl blacklist mode [blacklist|whitelist|off]`, syncing bundle-ID entries with `RootHideConfig.plist` when the RootHide config directory exists, and reporting dual-container + blacklist mode in `lhookctl status`.

4. **Pure-ObjC, PPL-Safe Daemon Hiding Hooks (`device/roothidehooks/l8roothidehooks.m`):**
   - Strictly scoped via `l8roothidehooks.plist` to `Executables: ["SpringBoard", "lsd"]`.
   - Uses only `method_setImplementation` with exact argument-count & type-encoding verification (zero `MSHookFunction` / zero executable-page writes -> compatible with both A13 TXM and A12 PPL `22H390`).
   - Marker-gated per-call by `<jbroot>/.liter8-roothide-hooks` (discovered via `l8_jbroot_from_dso()`, root-owned, non-group/other-writable; removing the marker immediately reverts to 100% stock pass-through).
   - Uses `proc_pidpath(pid, ...)` + shared `lhook_is_blacklisted()` (zero `jbserver`):
     - **`SpringBoard`**: `XBSnapshotContainerIdentity -snapshotContainerPath` redirection into `<jbroot>/var/mobile/Library/SplashBoard/Snapshots/` for non-Apple / Apple-internal IDs; `FBSystemService -openApplication:withOptions:originator:requestID:completion:` + `FBSApplicationLibrary -applicationInfoForBundleIdentifier:` hiding jailbreak/sensitive apps from blacklisted callers.
     - **`lsd`**: `_LSCanOpenURLManager -canOpenURL:publicSchemes:privateSchemes:XPCConnection:error:` + `-getIsURL:alwaysCheckable:hasHandler:` + `_LSURLOverride -initWithOriginalURL:` + `_LSDOpenClient -openApplicationWithIdentifier:...` + `-openURL:...` blocking blacklisted callers from probing jailbreak URL schemes and opening jailbreak bundle IDs.
   - Armed by `finalize.sh --jb-mode roothide` and restarted by `l8boot` on repeat boots when `<jbroot>/.liter8-roothide-hooks` is armed.

5. **Native `libroot.dylib` Compatibility Library + Pinned `RootHideManagerApp` & `RootHidePatcher`:**
   - `device/libroot/` (`libroot.h`, `libroot.c`, `build.sh`): universal `arm64 + arm64e (USR00)`, `-install_name @loader_path/.jbroot/usr/lib/libroot.dylib`, ad-hoc `flags=0x2`, zero entitlements, zero `jbserver`, implementing the standard `libroot` C API via `l8_jbroot_from_dso()` and `kern.bootsessionuuid`. Staged in `<jbroot>/usr/lib/libroot.dylib` in RootHide mode.
   - Verified `com.roothide.manager` `1.4.0` (`51c2b922...`) and `com.roothide.patcher` `2.1.4-1+debug` (`40b9aadd...`) link ONLY system frameworks + `@loader_path/.jbroot/usr/lib/libroothide.dylib` (zero `jbserver`), and `RootHideManagerApp` elevates via `posix_spawnattr_set_persona_np(99, ...)` (matching Liter8's `jbboot` persona 99).
   - `fetch_payloads.sh` (RootHide mode, graceful when offline) fetches, hash-verifies, strips `get-task-allow`, re-signs `RootHide.app` and `Patcher.app` with Liter8's sanitized 8-entitlement profile (`flags=0x2`), and stages them alongside their pinned `.deb`s; `finalize.sh` installs, overlays, holds in `apt-mark`, and registers via `uicache -p`.

6. **On-Device System Helper `/usr/local/bin/l8roothide` & Host CLI `liter8 fw roothide`:**
   - `device/roothide/l8roothide.c` (universal `arm64+arm64e`, pure C99, installed on System volume at `/usr/local/bin/l8roothide` so `rerandomize` never renames its own running executable!):
     - `l8roothide status`: reports mode, primary `<jbroot>`, secondary AppGroup root, session state, blacklist mode/count, `l8roothidehooks` marker, and rootless-leak scan (`/var/jb`, `/tmp/bin`, `/tmp/usr/bin`).
     - `l8roothide varclean [--check]`: implements upstream `VarCleanRules.json` detection-trace cleaning with explicit Apple + Liter8 system allowlists (preserving `/var/dropbear`, `/var/mobile/jbboot.log`, `/private/var/tmp/sbext.*`, `/var/mobile/.liter8-*`, `.jbroot-*`), strict symlink/traversal containment, and read-only `--check`.
     - `l8roothide rerandomize [--check] [--name .jbroot-<16HEX>] [--reboot]`: validates active RootHide root, generates CSPRNG XOR-checksummed `.jbroot-<NEW16HEX>`, atomically renames primary + secondary (with rollback on error), updates dual-container symlinks and dpkg post-invoke hook configs + `master.passwd` shell paths, runs `roothide-fixlinks` + `uicache -p` for installed RootHide apps, and optionally invokes `/usr/local/bin/l8reboot` (zero DFU needed).
   - Host CLI `liter8 fw roothide` (`status`, `blacklist`, `varclean`, `rerandomize`) via `Sources/Liter8CLI/FirmwareCommands.swift` + `scripts/device_roothide.py` over normal-boot SSH (revalidating `BuildManifest.plist` / `--board` / `--experimental`, refusing SSHRD).

---

## 2. Invariants Preserved

- Default mode remains `rootless` (`/var/jb`) everywhere; zero rootless behavior changes or regressions.
- No `MSHookFunction` or signed `__TEXT` page writes in any Liter8 component (100% A12 PPL `22H390` safe).
- No `jbserver` or kernel-R/W `dyldhook` dependency.
- All new features remain fail-closed, marker-gated or explicitly invoked, and thoroughly covered by host/SDK/integration tests.
