# Hybrid iOS 27.2.1 (`24B156`) on A12 `22H390` Usability, Provisioning, RootHide/Irisin & DSC VA-Mask Audit

- **Target:** `iPhone11,6` / `d331pap` (`T8020` A12, `22H390` iOS 18.7.12 boot/kernel/SEP + `24B156` iOS 27.2.1 donor userland & Cryptexes)
- **Date:** 2026-12-19
- **Scope:** Track 4 static audit & design across host Swift CLI (`Sources/Liter8CLI/`, `Sources/Liter8Core/`), Python orchestration (`scripts/`), device provisioning/boot/hooks (`device/`), staged artifacts (`work-d331pap-hybrid27/`), and live hybrid boot logs (`h27-spawn.log`, `launchd.log`, `launchd_cache_loader.log`, `keybagd.log.0`, `live_launchd.plist`), excluding Track 1 (`namespace: 9 code: 0x8`) and Track 2 (`namespace: 23 code: 0x20000020`) ownership.

---

## Executive Summary

| Checklist Area | Status | Key Conclusion |
| --- | --- | --- |
| 1. RootHide + Irisin + `lhook`/ElleKit on Hybrid iOS 27 | **ISSUES (6 actionable gaps)** | `FirmwareWorkflowRunner` misses `hybrid-bundle/` after `fw get-rd` and falls back to `sileo`; `wiki.qaq.irisind` is never started at boot (`jbboot.sh`/`l8boot.c`) or updated on `rerandomize`; `lhook.c` ignores `DISABLE_TWEAKS=1`; `wiki.qaq.irisin`/`irisin.app` are missing from 4 RootHide lists; `irisin-install` bypasses `dpkg.cfg.d` hooks; `work-d331pap-hybrid27` `preboot-stage/.01` was still unpatched alongside `.01.a12`. |
| 2. Diagnostic Tracing Hygiene in `lhook.c` | **ISSUES (minor hardening)** | `/dev/console`, `h27-spawn.log`, and signal crash handler are properly gated behind both `/usr/lib/.liter8-hybrid27-pid1` and `/usr/lib/.liter8-hybrid27-trace`; however, `hybrid27_pid1_trace_file()` lacks `O_NOFOLLOW` and calls `F_FULLFSYNC` on every trace write, `hybrid27_pid1_crash_handler()` uses async-signal-unsafe calls, and `sshrd_hybrid_transplant.sh` does not clean up trace markers/logs on `--rollback`. |
| 3. Remaining `ISA_MASK` (`0x1F67`) Hits in `24B156` DSC | **PASS (for `24B156` binary safety) + DESIGN PROVIDED** | `DyldSharedCacheA12VAMaskResolver.swift` and `scripts/hybrid_rootfs.py` currently only support `.01`. Exhaustive scan + disassembly of all 82 `24B156` subcaches proves **0** `0x1F67` hits in `WorkoutCore` and proves the 4 `JavaScriptCore` (`.07`) hits (`0x4232bd0`..`0x4232e44`) and all other non-`.01` hits are **integer alignment/bitmask arithmetic**, not VA/PAC masks (patching `.07` blindly would create a 64 GiB truncation bug). A decoupled, fail-closed multi-subcache architecture is designed below. |
| 4. Remaining `launchd.log` Errors (excl. Track 1 & 2) | **ISSUES (2 usability blockers + benign noise)** | `Failed to fchownat() a socket` (`EINVAL` 22 on `/var/run/{mDNSResponder,lockdown.sock,vpncontrol.sock}`) aborts `listen()` setup and prevents `mDNSResponder` from ever spawning (breaking DNS); `bcmwlan-0x1000006c3` `SIGSEGV` removes Wi-Fi DriverKit instance (cascading from `driverkitd` Track 2 crash or 22H390 DriverKit mismatch); `kpersona_find_by_type()` (`4,161x`) misses persona types `4` and `6`; `Sandbox violation: com.apple.cfprefsd.daemon` (`20x`) correlates within `1ms` with Track 2 kills. All 87 `Unknown key for plist importer` errors are stock `24B156` plist lint. |

---

## 1. Actionable Fixes (Prioritized)

### [P0] `Failed to fchownat() a socket` (`EINVAL` 22) Aborts `mDNSResponder` / `lockdownd` / `racoon` Listener Setup
- **Evidence:**
  - `launchd.log` lines `217`, `230`, `270`:
    - `L217`: `(user/501/com.apple.mDNSResponder.reloaded - Listeners) <Error>: Failed to fchownat() a socket: path=/var/run/mDNSResponder, uid=0, gid=1, error=Invalid argument (22)`
    - `L230`: `(user/501/com.apple.mobile.lockdown - MyUnixSocket) <Error>: Failed to fchownat() a socket: path=/var/run/lockdown.sock, uid=0, gid=1, error=Invalid argument (22)`
    - `L270`: `(user/501/com.apple.racoon - Listeners) <Error>: Failed to fchownat() a socket: path=/var/run/vpncontrol.sock, uid=0, gid=1, error=Invalid argument (22)`
  - `live_launchd.plist`:
    - `com.apple.mDNSResponder.plist`: `UserName=_mdnsresponder`, `GroupName=_mdnsresponder`, `Sockets.Listeners.SockPathName=/var/run/mDNSResponder` (`SockPathMode=438`).
    - `com.apple.mobile.lockdown.plist`: `MyUnixSocket.SockPathName=/var/run/lockdown.sock` (`SockPathMode=511`, IPv4/IPv6 port `62078`).
    - `com.apple.racoon.plist`: `Listeners.SockPathName=/var/run/vpncontrol.sock` (`SockPathMode=384`).
    - By contrast, `/System/Library/LaunchDaemons/com.apple.logd.plist` (`SockPathName=/var/run/syslog`, `SockType=dgram`, early-boot `system` domain) did not fail.
  - Disassembly of `22H390` `/sbin/launchd` (`0x10001cd24..0x10001cec8`) shows the exact socket-creation control flow:
    1. `fstatat(dirfd, name, &st, 0x800)` (`AT_SYMLINK_NOFOLLOW_ANY`) and `unlinkat(dirfd, name, 0x800)` run before `bind(...)`.
    2. `bind()` succeeded for all three sockets (`"Failed to bind() a socket"` does not appear in `launchd.log`).
    3. At `0x10001ce60..0x10001ce88`, `launchd` coerces `uid=0, gid=0` to `uid=0, gid=1` (`w9 = (uid == 0) ? 1 : 0; w23 = (gid == 0) ? w9 : gid`) and calls `fchownat(dirfd, name, uid, gid, flag)`.
    4. When `fchownat()` returns non-zero (`EINVAL = 22`), `launchd` branches (`cbnz w22, 0x10001cc44`) to cleanup, closing `dirfd` and **skipping `_listen` (`0x10001cc74`)**.
- **Consequence:** `mDNSResponder` logged only 1 line (`L217`) across the entire boot and **never spawned**, leaving `/var/run/mDNSResponder` un-listened and breaking DNS resolution (`apt`, Safari, Irisin network lookups). `lockdownd` also loses `/var/run/lockdown.sock` (usbmuxd/pairing/RemoteXPC), and `racoon` loses `/var/run/vpncontrol.sock`.
- **Root Cause & Design Fix:**
  - Inspect `24B156` `/sbin/launchd`'s `fchownat` call site (cannot inspect directly without mounting `24B156/os-dec/141-09290-223.dmg`) and `22H390` kernel `sys_fchownat` (`syscall 468`, verified in `24B156/cryptex-sys/extracted/libsystem_kernel.dylib` `_fchownat`). Likely `24B156` `launchd` passes an `AT_*` flag (`AT_SYMLINK_NOFOLLOW_ANY` `0x0800`, `AT_RESOLVE_BENEATH` `0x2000`, or `AT_UNIQUE` `0x8000` seen in macOS/iOS SDK `sys/fcntl.h`) that `22H390` XNU's `fchownat` rejects with `EINVAL` (notice `22H390` `launchd` passed `0x20 = AT_SYMLINK_NOFOLLOW` to `fchownat` even while passing `0x800` to `fstatat`/`unlinkat`).
  - **Fix options:** Either (a) interpose `fchownat` in `device/hybrid27fix/l8hybrid27.c` when PID 1 (`getpid() == 1`, gated by `.liter8-hybrid27-pid1`) strips unsupported `24B156` `AT_*` flags down to `AT_SYMLINK_NOFOLLOW` (`0x20`) or retries without the unsupported flag if `errno == EINVAL`, OR (b) verify/patch `22H390` kernel `fchownat` flag acceptance mask if warranted. Option (a) in `l8hybrid27.c` keeps the kernel unchanged and is reversible via marker/rollback.

---

### [P0] `FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan` Silently Defaults to `sileo` After `fw get-rd`
- **File & Lines:** `Sources/Liter8CLI/FirmwareWorkflowRunner.swift:327-388` (verified against `work-d331pap-hybrid27/`)
- **Defect:**
  - `fw provision` (`FirmwareCommands.swift:640-680`) and `fw finalize` (`FirmwareCommands.swift:739-769`) determine default `--pkg-manager` via `PackageManager.defaultFor(productVersion: profile.productVersion, isHybridIOS27: isHybridIOS27)` (`PackageManager.swift:20-32`).
  - `isHybridIOS27` (`FirmwareWorkflowRunner.swift:327-329`) checks `action == "hybrid-provision"`, `LITER8_HYBRID_IOS27 == "1"`, or `bootManifestUsesHybridKernelPlan(in: workDirectory)`.
  - `bootManifestUsesHybridKernelPlan(in:)` (`lines 357-388`) checks:
    1. `<workDir>/Ramdisk/liter8-boot.json` (`"kernelPlan" == "boot-hybrid-sep"`), which `fw get-rd` overwrites with `"mode": "restore"` and no `"kernelPlan"` (verified in `work-d331pap-hybrid27/Ramdisk/liter8-boot.json:1-99`).
    2. Three top-level paths: `<workDir>/hybrid-bundle.json`, `<workDir>/hybrid-overlay-manifest.json`, and `<workDir>/preboot-stage/hybrid-cryptex-manifest.json`.
  - In `work-d331pap-hybrid27/` (verified in `prepare-bundle.json` and `hybrid-bundle/hybrid-bundle.json`), `prepare-bundle` places those manifests inside **`<workDir>/hybrid-bundle/`** (`hybrid-bundle/hybrid-bundle.json`, `hybrid-bundle/hybrid-overlay-manifest.json`, `hybrid-bundle/preboot-stage/hybrid-cryptex-manifest.json`) and writes `prepare-bundle.json` at `<workDir>/prepare-bundle.json`. Neither `<workDir>/hybrid-bundle/*` nor `<workDir>/prepare-bundle.json` nor saved boot manifests is checked, while `context.json:99` has `"productVersion": "18.7.12"`.
- **Consequence:** Running `fw provision --jb-mode roothide` or `fw finalize --jb-mode roothide` on a hybrid work-dir after `fw get-rd` (without explicitly passing `--pkg-manager irisin`) resolves `isHybridIOS27 = false`, sets `LITER8_PKG_MANAGER=sileo`, skips Irisin, and provisions/installs `Sileo.app` instead. (Standalone `device/sshrd_provision.sh:69` and `device/finalize.sh:47` also fall back to `sileo` when invoked outside Swift without `LITER8_PKG_MANAGER`.)
- **Design Fix:**
  - Update `bootManifestUsesHybridKernelPlan(in:)` in `Sources/Liter8CLI/FirmwareWorkflowRunner.swift:371-377` to also check:
    - `workDirectory/prepare-bundle.json`
    - `workDirectory/hybrid-bundle/hybrid-bundle.json`
    - `workDirectory/hybrid-bundle/hybrid-overlay-manifest.json`
    - `workDirectory/hybrid-bundle/preboot-stage/hybrid-cryptex-manifest.json`
    - `workDirectory/boot/liter8-boot.json` (checking `"kernelPlan": "boot-hybrid-sep"`).
  - Add regression unit tests in `Tests/` for a work directory where `Ramdisk/liter8-boot.json` has `"mode": "restore"` and manifests live under `hybrid-bundle/`.

---

### [P0] `wiki.qaq.irisind` Is Never Bootstrapped at Boot and Breaks Across `l8roothide rerandomize`
- **Files & Lines:**
  - `device/boot/jbboot.sh:1-112`
  - `device/boothelper/l8boot.c:499-663`
  - `device/roothide/l8roothide.c:615-655`
- **Defect:**
  1. `wiki.qaq.irisin` `5.1.11` uses an on-demand root LaunchDaemon (`<jbroot>/Library/LaunchDaemons/wiki.qaq.irisind.plist`, Mach service `wiki.qaq.irisin.service`) and helper `<jbroot>/usr/libexec/irisin-install` rather than a setuid helper inside `.app` (`docs/research/IRISIN_PACKAGE_MANAGER.md:123-130, 223, 246-250`).
  2. `finalize.sh:1002` (`dpkg -i`) executes `DEBIAN/postinst`, which bootstraps `irisind` only into the *current* live `launchd` session.
  3. Neither `device/boot/jbboot.sh` nor `device/boothelper/l8boot.c` (`restart_opted_in_daemons()` / `auto_enable()`) ever loads `<jbroot>/Library/LaunchDaemons/wiki.qaq.irisind.plist` (or invokes `irisin-install <<< '{"bootstrapIrisinDaemon":{}}'`) after `/private/var` mounts at normal boot or userspace reboot.
  4. In RootHide mode, `device/roothide/l8roothide.c:615-655` (`cmd_rerandomize`) updates `old_name` -> `new_name` in `kRewriteFiles[]` (`liter8-roothide-fixlinks`, `liter8-tweaksign`, `etc/master.passwd`) and runs `uicache -p` over `kApps[]` (`Sileo.app`, `RootHide.app`, `Patcher.app`), but **never** updates `Library/LaunchDaemons/wiki.qaq.irisind.plist`, never re-bootstraps `wiki.qaq.irisind`, and never re-registers `Applications/irisin.app`.
- **Consequence:** Every cold boot or userspace reboot leaves `wiki.qaq.irisin.service` unregistered in `launchd` (`Irisin.app` cannot connect to `irisind` to install/remove packages). Running `l8roothide rerandomize` leaves stale `.jbroot-<OLD>` paths in `wiki.qaq.irisind.plist` and fails to re-register `irisin.app`.
- **Design Fix:**
  - In `device/boothelper/l8boot.c` (post-mount, after `resolve_paths()` and before `auto_enable()` finishes / after `ensure_var_suid()`): if `<jbroot>/Library/LaunchDaemons/wiki.qaq.irisind.plist` and `<jbroot>/usr/libexec/irisin-install` exist as trusted root-owned (`uid == 0`, non-group/other-writable, non-symlink) files, spawn `<jbroot>/usr/libexec/irisin-install` feeding `{"bootstrapIrisinDaemon":{}}\n` on stdin (idempotent, preserves `IcliKit`'s RootHide `__Patched` + plist path normalization and requires no separate `launchctl` binary). Ensure failure is logged without aborting `l8boot` or Dropbear/SpringBoard respring.
  - In `device/roothide/l8roothide.c:615-655`: add `"Library/LaunchDaemons/wiki.qaq.irisind.plist"` to `kRewriteFiles[]`, `"Applications/irisin.app"` to `kApps[]` (`cmd_rerandomize`), and if `usr/libexec/irisin-install` is present, invoke `irisin-install` (`bootoutIrisinDaemon` before or `bootstrapIrisinDaemon` after rename) + add `wiki.qaq.irisin` cleanup entries to `kVarCleanRules`.

---

### [P1] `lhook.c` Ignores `DISABLE_TWEAKS=1` and Omits Irisin Daemons/App from RootHide Exemption/Hiding/Fixlinks Lists
- **Files & Lines:**
  - `device/launchdhook/lhook.c:152-158, 526-540, 1023-1033, 1511-1589`
  - `device/launchdhook/lhook.deny:1-15`
  - `device/launchdhook/lhook_blacklist.h:103-121`
  - `device/roothidehooks/l8roothidehooks.m:207-250`
  - `device/roothide_fixlinks.py:25-37` & `device/tweaksign/roothide-fixlinks.sh:283`
- **Defects:**
  1. **`lhook.c` does not honor `DISABLE_TWEAKS=1`:** `wiki.qaq.irisind.plist` sets `EnvironmentVariables: {DISABLE_TWEAKS: "1"}` and `irisin-install` sets `DISABLE_TWEAKS=1` for maintainer scripts (`docs/research/IRISIN_PACKAGE_MANAGER.md:129, 258`). However, `lhook.c:1514` (`liter8_load_tweaks`) only checks `_SafeMode` and `_MSSafeMode`, and `spawn_common()` (`lines 1023-1033`) only checks `denied_at()` and `S_ISUID|S_ISGID`. Since `irisind`, `irisin-install`, and `irisin-cli` are `0755` non-setuid and absent from both `kDefaultDeny` (`lhook.c:152-158`) and `device/launchdhook/lhook.deny` (`lines 1-15`), `lhook` injects `TweakLoader.dylib`/`ElleKit` (and `roothideinit.dylib`) into them.
  2. **RootHide exemption missing:** `lhook_is_builtin_exempt_bundle_id()` (`lhook_blacklist.h:107-114`) exempts `org.coolstar.SileoStore`, `com.roothide.manager`, `com.roothide.patcher`, `xyz.willy.Zebra`, `com.opa334.TrollStore`, `com.opa334.TrollStoreLite` — missing `"wiki.qaq.irisin"`.
  3. **RootHide hiding missing:** `l8_rh_is_sensitive_app_id()` (`l8roothidehooks.m:209-224`) omits `"wiki.qaq.irisin"`, and `l8_rh_is_known_jb_scheme()` (`l8roothidehooks.m:235-245`) omits `"irisin"`.
  4. **`.jbroot` repair list missing:** `KNOWN_RUNTIME_DIRS` (`device/roothide_fixlinks.py:34-36`) and `device/tweaksign/roothide-fixlinks.sh:283` include `Applications/Sileo.app`, `Applications/RootHide.app`, `Applications/Patcher.app`, omitting `"Applications/irisin.app"`.
- **Consequence:** Under RootHide whitelist mode or after installing/updating packages, `irisin.app` can be unexpectedly blacklisted or miss `.jbroot` repair; blacklisted detection apps querying `canOpenURL:` for `irisin://` can detect jailbreak presence; and `irisind`/`irisin-install`/dpkg maintainer scripts receive unwanted tweak injection despite `DISABLE_TWEAKS=1`.
- **Design Fix:**
  - Add `"irisind"`, `"irisin-install"`, `"irisin-cli"` to `kDefaultDeny` (`lhook.c:152-158`), `device/launchdhook/lhook.deny`, and the Selective-Upgrade merge list in `device/launchdhook/install-sshrd.sh:91` (keep `l8hybrid27.dylib` injection independent if desired, or review whether `irisind` needs `l8hybrid27.dylib`). Also check `envp` / `getenv("DISABLE_TWEAKS")` truthiness (`"1"`) in `lhook.c` (`spawn_common` for `inject` and `liter8_load_tweaks`) to honor upstream `DISABLE_TWEAKS=1`.
  - Add `"wiki.qaq.irisin"` to `lhook_is_builtin_exempt_bundle_id()` and `l8_rh_is_sensitive_app_id()`, `"irisin"` to `l8_rh_is_known_jb_scheme()`, and `"Applications/irisin.app"` to `KNOWN_RUNTIME_DIRS` in `device/roothide_fixlinks.py` and `device/tweaksign/roothide-fixlinks.sh`.

---

### [P1] `irisin-install` Bypasses `/etc/dpkg/dpkg.cfg.d/` (`liter8-roothide-fixlinks` and `liter8-tweaksign`)
- **Evidence:** `docs/research/IRISIN_PACKAGE_MANAGER.md:225, 252-255`; `device/finalize.sh:831-843, 1775-1780`.
- **Defect:** `irisin-install` unpacks `.deb` archives natively via static `libarchive`/`libsolv` and updates `/Library/dpkg/status` without executing `/usr/bin/dpkg`. Consequently, Liter8's `dpkg.cfg.d` `post-invoke` hooks (`liter8-roothide-fixlinks` and `liter8-tweaksign`) never fire on packages/tweaks installed through Irisin GUI or `irisin-cli`.
- **Consequence:** Third-party tweaks/libraries installed via Irisin in RootHide mode that carry `flags=0x0` CodeDirectories or rely on synthesized `@loader_path/.jbroot` symlinks will not be re-signed or linked until manually running `roothide-fixlinks` + `tweaksign` over SSH.
- **Design Fix (in Liter8 without modifying upstream Irisin binary):**
  - Provide a lightweight post-install / respring hook or helper command (e.g., invoke `roothide-fixlinks` and `tweaksign` in `l8boot`/`l8reboot` or document a `tweaksign`/`roothide-fixlinks` pass before `SpringBoard` respring; note `ldid` + `roothide-fixlinks` on `usr/lib/TweakInject` and `Library/PreferenceBundles` are fast and idempotent). Long term, request/patch upstream `Irisin` `InstallerRunner` to invoke `post-invoke` scripts when present.

---

### [P1] `bcmwlan-0x1000006c3` (`com.apple.DriverKit-AppleBCMWLAN`) `SIGSEGV` Permanently Removes WLAN DriverKit Service
- **Evidence:** `launchd.log` lines `2098-2138`, `2170-2172`, `2434-2444`.
- **Observation:**
  - `L2138` (`02:42:43.581`): `Successfully spawned com.apple.DriverKit-AppleBCMWLAN[129] because launch job demand`
  - `L2170` (`02:42:43.627`): `user/501/com.apple.driverkitd [86] exited with exit reason (namespace: 23 code: 0x2000002000002303) - OS_REASON_GUARD`
  - `L2434` (`02:42:43.872`): `system/com.apple.bcmwlan-0x1000006c3 [129] exited due to SIGSEGV | sent by exc handler[129], ran for 138ms`
  - `L2435`: `service only configured to run once, removing` (and removed at `L2441-2444`).
- **Assessment:** Two mechanisms could explain this crash:
  1. `driverkitd [86]` died to Track 2 (`OS_REASON_GUARD`, which looped every ~10s at `L3944`, `L5470`, `L7064`, ..., `L53180`) 245ms before `bcmwlan` segfaulted; `bcmwlan` may have faulted on a broken/null DriverKit IPC connection with `driverkitd`.
  2. Alternatively, `24B156`'s `com.apple.DriverKit-AppleBCMWLAN.dext` may hit an iOS 27 vs `22H390` kernel `IOUserServer` / DriverKit ABI mismatch or a VA/PAC mask inside the dext binary (outside the DSC).
- **Next Step:** Re-check immediately after Track 2 (`namespace: 23 code: 0x20000020`) keeps `driverkitd` alive; if `bcmwlan` still segfaults with `driverkitd` running, capture its crash report (`PC`/`LR`/register state) and compare `22H390` vs `24B156` `AppleBCMWLAN` dext/firmware. (Hardware-unverified whether Wi-Fi works until Track 2 is fixed.)

---

### [P1] Unpatched `.01` Staged Alongside `.01.a12` in Current `work-d331pap-hybrid27/hybrid-bundle/preboot-stage/`
- **Evidence:** Direct inspection of `/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/hybrid-bundle/preboot-stage/`:
  - `Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01` (`mtime=2026-11-06 15:52:57`, `headerSHA256 = 20090e34de7c592178bdf00e9ae93451aa9de62c3e07518404ad1a4314b4cb05`, word at `0x5244` = **`0x927d9e11`**, unpatched `0x1F67`).
  - `Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01.a12` (`mtime=2026-12-18 19:03:50`, `headerSHA256 = d16c38e2ae34870b780f312026698e28d0f1fe1916723da74fa8236d43feb23b`, word at `0x5244` = **`0x927d8211`**, patched `0x1F60`).
  - `hybrid-cryptex-manifest.json` records `dscA12VAMaskPatch: None` and the unpatched `.01` digest (`20090e34...`), matching `dsc-a12-va-mask-records.json` (`335` records, `mtime=2026-12-18 19:03:50`).
- **Assessment:** Current `scripts/hybrid_rootfs.py:809` atomically replaces `dyld_shared_cache_arm64e.01` in place and re-computes `dsc_info` (`line 1004`), so `work-d331pap-hybrid27`'s staging directory is a pre-integration artifact. However, verify that the live device's `/mnt6/Cryptexes/OS/.../dyld_shared_cache_arm64e.01` actually carries the `.01.a12` patched copy (not the unpatched `.01`), and ensure `.01.a12` leftover files are not synced onto Preboot.

---

### [P2] Diagnostic Tracing Hygiene Hardening in `device/launchdhook/lhook.c`
- **Gating Audit (Verified Safe Default-Off):**
  - `LHOOK_HYBRID27_TRACE_MARKER_PATH` (`lhook.c:87-90`) is `/usr/lib/.liter8-hybrid27-trace`.
  - Every `hybrid27_pid1_console()` (`lhook.c:911-915`, `994-998`, `1134`, `1161`, `1171`, `1633`), `hybrid27_pid1_trace_file()` (`lines 671-682`, `937-955`, `962-980`, `1181-1240`), and `hybrid27_pid1_install_crash_handler()` (`lines 1327-1346`, `1631`) checks **both** `getpid() == 1` (at call sites / install), `hybrid27_trusted_marker_at(kHybrid27Pid1Marker)`, and `hybrid27_trusted_marker_at(kHybrid27TraceMarker)` (`lhook.c:255-276`: `lstat`, `S_ISREG`, `uid == 0`, non-`S_IWGRP|S_IWOTH`).
  - When `.liter8-hybrid27-trace` is absent, normal hybrid boot and SSH recovery emit **zero** `/dev/console` `[lhook-h27]` spam, zero `/private/var/tmp/h27-spawn.log` writes, zero `marker_thread` heartbeat loops, and zero custom signal handlers in PID 1.
- **Concrete Hygiene Defects to Fix:**
  1. **Symlink + Sync Overhead in `hybrid27_pid1_trace_file()` (`lhook.c:649-658`):**
     - `open("/private/var/tmp/h27-spawn.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644)` **omits `O_NOFOLLOW`**. In `/private/var/tmp` (sticky world-writable), a pre-existing symlink could redirect PID 1 writes when tracing is armed.
     - Calls `fcntl(fd, F_FULLFSYNC)` synchronously on **every** `posix_spawn` entry and return (`>600` flushes during early boot) plus heartbeats — unnecessary for normal diagnostic tracing and can stall PID 1 `posix_spawn` under I/O load. Replace `F_FULLFSYNC` with `write()` only (or `fsync` at crash time only) and add `O_NOFOLLOW` (plus verify `lstat` -> regular file or create with `O_NOFOLLOW`).
  2. **Async-Signal-Unsafe Calls in `hybrid27_pid1_crash_handler()` (`lhook.c:1253-1325`):**
     - Calls `snprintf()`, `dladdr()`, and `raise(sig)` inside a signal handler. Acceptable only when explicitly opt-in via `.liter8-hybrid27-trace`, but should stay strictly behind that marker, skip `F_FULLFSYNC`, and ideally write stack/register dump using async-signal-safe hex formatting + `kill(getpid(), sig)`.
  3. **Trace Marker / Log Cleanup in `device/sshrd_hybrid_transplant.sh`:**
     - `sshrd_hybrid_transplant.sh` (`lines 1-849`) neither arms `/mnt1/usr/lib/.liter8-hybrid27-trace` nor removes stale `/mnt1/usr/lib/.liter8-hybrid27-trace` or `/mnt2/tmp/h27-spawn.log` on `--rollback` or non-trace `apply`. Add explicit removal of `/mnt1/usr/lib/.liter8-hybrid27-trace` (or warning on `--check`) during `--rollback` / clean `apply` so a debug-traced System volume cannot accidentally remain traced after rollback.
  4. **`write_to()` in `lhook.c:591-597`:** Unconditional 1-line PID 1 proof-of-load to `/var/tmp/lhook.log` / `/tmp/lhook.log` (`line 619`) also uses `open(..., O_WRONLY | O_CREAT | O_APPEND, 0644)` without `O_NOFOLLOW`; add `O_NOFOLLOW`.

---

## 2. Checklist #3 Deep Dive: `24B156` DSC `ISA_MASK` Scan & Multi-Subcache Extension Design

### 2.1 Current Coverage vs Exhaustive `24B156` Subcache Audit
- **Current state:**
  - `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12VAMaskResolver.swift:55-58` unconditionally calls `layout.dylib(named: "/usr/lib/libobjc.A.dylib")` and `layout.dylib(named: "/usr/lib/swift/libswiftCore.dylib")`. Passing `.07` (`JavaScriptCore`) or any subcache without both dylibs throws `PatchfinderError.missingAnchor`.
  - `scripts/hybrid_rootfs.py:55-58, 704-849, 911-965` hardcodes `DSC_SUBCACHE_01_NAME = "dyld_shared_cache_arm64e.01"` and invokes `liter8 apply userland dsc-a12-va-mask` exclusively on `.01`.
- **Direct scan of all 83 DSC files in `work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/`** (filtering executable RX mappings for all 64-bit logical immediates `(word & 0x9FFF_FC00) == (0x9240_0000 | (0x1F67 << 10))`, covering `AND`/`ORR`/`MOV`/`EOR`/`ANDS` with `#0x000007fffffffff8`, plus RO mappings for 8-byte aligned `0x000007fffffffff8`):

| Subcache | Image / Section | Hits (`0x1F67` / U64) | Disassembled / Verified Semantics | Patch Needed? |
| --- | --- | --- | --- | --- |
| `.01` | `/usr/lib/libobjc.A.dylib` (`__text`, `__const`) | 230 `AND`, 4 `ANDS`, 68 `MOV`, 2 `U64` | True 43-bit `ISA_MASK` / `class_rw_data_mask` (`36`-bit/`39`-bit A12 clamp). | **YES (already covered: 304 records)** |
| `.01` | `/usr/lib/swift/libswiftCore.dylib` (`__text`) | 9 `AND` (`0x18d0a14`..`0x1a402d0`) | True `cls->data()` pointer masks preceded by `[xB, #0x20]` load. | **YES (already covered: 9/9 records)** |
| `.07` | `JavaScriptCore` (`__text`: `0x4232bd0`, `0x4232bec`, `0x4232e28`, `0x4232e44`) | **4 `AND`** | **Integer byte-size rounding** (`madd x21, x3, x8, #7; and x8, x21, #0x7fffffffff8; cmp x8, #0x1f60` and `lsr x9, x9, #1; and x9, x9, #0x7fffffffff8`). **NOT pointer masks.** | **NO — DO NOT PATCH** (clamping `#0x7fffffffff8` to 36/39 bits would wrap `x3 * w4 >= 64 GiB` below `0x1f60`!) |
| `.07` | `ColorSync` (`__const`) | 1 `AND` (non-code) | Literal constant bytes inside `__TEXT,__const`. | **NO** |
| `.32` | `WorkoutCore` (all 55 sections) | **0** (`0` logical-imm `0x1F67`, `0` `MOVK #7<<32`, `0` `U64` `0x7ffffffff8`/`0x7ffffffffff`) | Only 3 `BL` offsets and SIMD/float constants have bits `[22:10] == 0x1F67`. | **NO** |
| `.05` | `HealthKit` (`__const`) | 1 `EOR` | Non-code `__TEXT,__const` bytes. | **NO** |
| `.11` | `MediaExperience` (`__text`: `0x6e1e1f8`) | 1 `ORR` | `orr x8, x20, #0x7fffffffff8` (bitfield set, not pointer mask). | **NO** |
| `.13` | `VFX` (`__text`: `0x28ef8b8`) | 1 `AND` | `add x8, x21, #7; and x11, x8, #0x7fffffffff8` (size rounding). | **NO** |
| `.17`, `.48`, `.50`, `.65` | `TextComposer`, `USDKit`, `CoreALD`, `PrivateSearchCore`, `ProVideo`, `SLOM*` | 1–3 each | Non-code sections (`__const`, `__eh_frame`, `__swift5_typeref`). | **NO** |
| `.34` | `libLLVM.dylib` (`__text`) | 5 `AND`, 2 `ORR` | `and x8, x8, #0x7fffffffff8; orr x21, x8, #2` (bitmask/PointerIntPair) & `orr x8, x9, #0x7fffffffff8`. | **NO** |
| `.57` | `libGPUCompilerImplLazy.dylib` (`__text`: `0x22dcecc`) | 1 `AND` | `mov w9, #1; lsl x8, x9, x8; and x8, x8, #0x7fffffffff8` (switch bit-test). | **NO** |

- **Additional `.07` `JavaScriptCore` observation:** `JavaScriptCore` `__text` also contains `1,018` instances of `AND #0x00000ffffffffff8` (`44`-bit) and `517` instances of `AND #0x00000fffffffffff` (`CompactPtr`/JSCell payload extraction on untagged/`< 2^36` data pointers). Because A12 `22H390` `VM_MAX_ADDRESS` is `0x0fc0000000` (36 bits) and data pointers are not PAC-signed, those masks are expected to preserve valid 36-bit user data VAs, though WebKit/Safari/Irisin runtime execution remains **unverified on device** until Track 1 and Track 2 are cleared.

### 2.2 Clean, Semantic, Fail-Closed Multi-Subcache Extension Design
Even though `24B156` needs VA-mask patches **only** in `.01` today, coupling `DyldSharedCacheA12VAMaskResolver.swift` and `scripts/hybrid_rootfs.py` solely to `.01` with both `libobjc` and `libswiftCore` required in the same file is brittle across future iOS 27 builds (if Apple moves `libobjc` and `libswiftCore` into separate subcaches or a WebKit/JSC PAC mask appears later).

1. **Swift Resolver (`Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12VAMaskResolver.swift`):**
   - Replace the hardcoded `libobjc` + `libswiftCore` dual-lookup in `resolve(in:)` (`lines 55-111`) with a **registered per-dylib target table**:
     - Target `"libobjc"` (`/usr/lib/libobjc.A.dylib`): if present in `layout.dylibs`, require `resolveLibobjcText` AND `resolveLibobjcConst` to match strictly (`>0` candidates, no mixed state, all invariants unchanged); emit records.
     - Target `"libswiftCore"` (`/usr/lib/swift/libswiftCore.dylib`): if present in `layout.dylibs`, require `resolveLibswiftCoreText` (`isSwiftClassDataMask`) to find `>0` clean/patched candidates with zero mixed state; emit records.
     - Future semantic target rules (e.g., if hardware testing ever proves a PAC-bearing JSC pointer mask in `JavaScriptCore` `.07`, add a dedicated `isJSC...` structural predecessor check rather than generic `0x1F67` matching).
   - **Fail-closed behavior across subcaches:**
     - Add a mode or entry point (`resolveSubcache(in:requireAtLeastOneTarget: Bool = false)`) alongside `resolve(in:)` (keeping `resolve(in:)` strict for `.01` / CLI single-file calls, OR requiring the subcache header + `CS_CodeDirectory` to validate cleanly via `DyldSharedCacheLayout(image:)`, returning `[]` when zero registered target dylibs reside in that subcache, and failing closed whenever a registered target dylib *is* present but its sections/anchors/pre-images are missing, ambiguous, or mixed).
     - Keep `validateNonOverlappingCodeRecords` and `buildCodeSignatureRecords` (`lines 645-760`) unchanged so every modified subcache atomically updates its own 16 KiB `CS_CodeDirectory` SHA-256 slots.
2. **Swift CLI (`Sources/Liter8CLI/PatchCommands.swift`):**
   - Either add a `--allow-no-targets` / `resolve-dsc-tree` / `apply-dsc-tree` subcommand (or `userland dsc-a12-va-mask-dir`) that walks a `com.apple.dyld/` directory containing `dyld_shared_cache_*` subcaches with `CS_SuperBlob` headers, verifies `libobjc.A.dylib` and `libswiftCore.dylib` are each found **exactly once** across the entire subcache set (preserving cross-subcache completeness!), applies patches + `CS_CodeDirectory` updates only to subcaches that actually have records, and writes a single combined/per-subcache `--records-out` manifest.
   - This eliminates spawning 82 separate Swift subprocesses from Python and guarantees at the Swift boundary that no target dylib was silently skipped because a subcache split changed between iOS 27 builds.
3. **Python Orchestrator (`scripts/hybrid_rootfs.py:55-58, 704-849, 911-1048`):**
   - Instead of checking only `DSC_SUBCACHE_01_RELPATH`, enumerate staged `dyld_shared_cache_arm64e.*` files carrying `DSC_ARM64E_MAGIC` (excluding `.symbols`, `.a2s`, `.atlas`, `.dylddata`, `.dyldreadonly`, `.dyldlinkedit` or letting the Swift CLI validate `CS_SuperBlob` and target dylib coverage across all `dyld_v1  arm64e` subcaches), atomically replace any modified subcache, record all modified subcaches in `hybrid-cryptex-manifest.json` (`dscA12VAMaskPatches` list + backwards-compatible `dscA12VAMaskPatch`), and verify `apply`/`check` parity.

---

## 3. Categorized Remaining `launchd.log` Errors (Checklist #4)

Total lines in `launchd.log`: `54,353` (`2,051` process exits total: `979` Track 1 `ns 9 / 0x8`, `1,068` Track 2 `ns 23 / 0x20000020`, `4` non-Track1/2 exits: `bcmwlan SIGSEGV`, `SpringBoard[36]` expected `l8boot` respring `SIGKILL`, `securityresearchdeviceinit exit(0)`, `mtmergeprops exit(0)`).

### 3.1 Actionable / Usability-Relevant (Non-Benign)
1. **`Failed to fchownat() a socket` (`EINVAL` 22) — 3 occurrences (`L217`, `L230`, `L270`)**: Breaks `/var/run/mDNSResponder` (DNS), `/var/run/lockdown.sock`, `/var/run/vpncontrol.sock` listener `listen()` setup *(see Section 1 [P0])*.
2. **`bcmwlan-0x1000006c3 [129]` `SIGSEGV` (`ran for 138ms`, `L2434`)**: DriverKit WLAN dext dies once and is permanently removed (`L2435`), right after `driverkitd [86]` dies with Track 2 `OS_REASON_GUARD` (`L2170`) *(see Section 1 [P1])*.
3. **`Unable to find persona with type 6 / type 4` (`3,892x` type 6 + `269x` type 4; `4,161x` `kpersona_find_by_type() failed with ret -1 errno 3`)**: `24B156` `launchd` continuously looks up `PERSONA_SYSTEM` (`4`) and `PERSONA_SYSTEM_PROXY` (`6`) across `user/501` spawns (`L441-452`, `L2425-2447`). Look at `L2479`: `usermanagerd[113]` logged `failed activation: name = com.apple.mobile.usermanagerd.xpc, error = 37: Operation already in progress`, and `jbboot`/`personaalloc` only creates persona `99`. Whether `22H390` kernel lacks persona type `6` or `usermanagerd` failed persona provisioning due to Track 1/2/keybag state should be checked once Track 1/2 are clear.
4. **`Sandbox violation: endpoint = com.apple.cfprefsd.daemon (Sandbox restriction)` (`20x`, `L2271-2277`, `L2620`, `L2756`, `L10784`, `L38303`, `L44293`)**: `mediaremoted`, `runningboardd`, `configd`, `driverkitd`, `coreauthd`, `accountsd`, `powerexceptionsd`, `powerexperienced` get `error = 159: Sandbox restriction` looking up `com.apple.cfprefsd.daemon`, immediately preceding `OS_REASON_GUARD` (`ns 23 / 0x20000020...`) within `<1ms`, while `cfprefsd.xpc.daemon` itself dies 36x to Track 1 (`ns 9 / 0x8`, `L2018`).
5. **`assertion failed: 24B156: launchd + 203480 [B6C82430-974D-3E03-AE51-F9AFD8EEC778]: 0x4` (`L177`)**: Fires once during `02:42:39.334` LaunchDaemon plist import between `com.apple.dietapplecamerad` and `com.apple.donotdisturbd`. Needs disassembly of `24B156` `launchd` at `+0x31ad8` to confirm cause/impact (non-fatal to PID 1 startup).

### 3.2 Secondary / Benign / Expected Stock Noise
- **`Unknown key for plist importer` (`87` instances across Apple's own `24B156` plists)**:
  - Verified directly in `live_launchd.plist`: Apple typos (`EnvironmentalVariables` in `familycircled`/`familynotification`/`peopled`), commented-out `NO_StandardOutPath`/`NO_EnvironmentVariables` (`searchd`, `spotlightknowledged`), os_log keys (`Debug`/`Info`/`DEFAULT-OPTIONS` in `preboardservice_v2`), `AppIntents`, `TransactionTimeLimitEnabled`, `LimitLoadToDeveloperMode`, `CFBundleName`, `_JetsamPropertiesIdentifier` (`bcmwlan`). **Zero** warnings on `com.dropbear`, `com.jbboot`, or `com.liter8.ddi-services`. **Benign.**
- **Hardware / Variant Plist Filtering (`error = 138` / `error = 158`, `L67`, `L117`, `L156-176`, `L309-320`, `L424-435`)**:
  - `.darwinos.plist`, `-nonui.plist`, `checkerboard`, `threadradiod`, `CommCenter-noncellular` rejected as expected on iOS cellular hardware. **Benign.**
- **Apple Stock Plist Lint / Type / Event Warnings**:
  - `Invalid type for plist importer` (`4x`: `geod`/`adprivacyd` `StartInterval` double, `liveactivitiesd` `ThrottleInterval` string, `preboardservice_v2` `Debug` dict); `Invalid type for a LaunchEvent stream` (`com.apple.alarm/bool` in `accessorysensormgrd`, `donotdisturbd`, `maild`, `remindd`, `routined`, etc.); deprecated keys (`ServiceIPC`, `HopefullyExitsLast`, `JetsamMemoryLimit`, `ThrottleInterval set to zero`); `Accumulated more than 512 subscriptions` (`L182`); `Disallowing environment variable: DYLD_PAGEIN_LINKING` (`fairplaydeviceidentityd`, `L187`); `Failed to register daemon notification endpoint` (`mobilerepaird`/`modelmanagerd`, `L231-235`); `Exceeded max diagnostic thread count for type throttling (8)` (`1,671x` crash-loop symptom). **Benign / secondary symptoms.**
- **Healthy Boot & Provisioning Signals Observed in `h27_logs`:**
  - `launchd_cache_loader.log`: loaded unsecure `/System/Library/xpc/launchd.plist` cleanly (`Cache sent to launchd successfully`).
  - `com.jbboot` (`pid 44`), `com.liter8.ddi-services` (`pid 75`), `com.dropbear` (`pid 87`) spawned cleanly.
  - `l8boot[120]` enabled `.lhook_enabled` and killed `SpringBoard[36]` (`L4814`), transitioning spawns to `inj=1 h27=1` (`h27-spawn.log:L417`, `SpringBoard[218]` spawned at `L4830` and survived `22.982s` until Track 2 `OS_REASON_GUARD` at `L8120`).

---

## 4. Unverified-Hardware Paths & Smallest Discriminating Tests

Because Track 1 (`ns 9 / 0x8`) kills `xpcproxy` -> `cfprefsd`, `lockdownd`, `lsd`, etc., and Track 2 (`ns 23 / 0x20000020`) kills `SpringBoard[218]` / `runningboardd` / `configd` / `driverkitd`, the following remain **unverified on live hardware**:
1. **End-to-end RootHide + ElleKit tweak loading & `l8roothidehooks` (`SpringBoard` + `lsd`)**: Once Track 1 & 2 keep `SpringBoard` and `lsd` alive past `inj=1`, verify `os_log` shows `Liter8: ElleKit loaded ... executable=SpringBoard` and `l8roothidehooks: ... installed`.
2. **Irisin (`wiki.qaq.irisin` `5.1.11`) AMFI acceptance, `irisind` XPC auth, and post-reboot persistence**: Once SSH + `dpkg`/package install + `SpringBoard` survive, test `irisin-cli`, `irisin-install <<< '{"bootstrapIrisinDaemon":{}}'`, `Irisin.app` launch, package install (including a RootHide tweak `.deb`), and cold reboot recovery after adding the `l8boot.c` + `lhook.deny` + `l8roothide.c` fixes.
3. **WebKit / `JavaScriptCore` (`.07`) runtime stability on `22H390` A12**: After `mDNSResponder` `fchownat` fix + Track 1/2 fixes, load a JS-heavy page in Safari/WebContent (and Irisin `WebUI`) and verify zero `SIGSEGV` in `JavaScriptCore` (confirming `0x00000ffffffffff8` / `0x1F26` / `0x1F67` instructions do not carry dirty upper PAC bits `[43:39]`).
4. **WLAN (`bcmwlan`) dext stability with live `driverkitd`**: Check whether `com.apple.DriverKit-AppleBCMWLAN` survives initialization once `driverkitd` no longer exits with Track 2 `OS_REASON_GUARD`.
5. **Preboot `.01` deployment verification**: Confirm the device's Preboot `Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01` matches the `.01.a12` patched SHA-256 rather than the stale unpatched `.01` observed inside `work-d331pap-hybrid27/hybrid-bundle/preboot-stage/`.
