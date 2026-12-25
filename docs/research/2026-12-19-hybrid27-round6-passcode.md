# Hybrid iOS 27 (24B156 on 22H390) Round 6: Domestic Software Passcode Research & Root-Cause Design

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`, A12 `T8020`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (`boot-hybrid-sep` + `normal-hybrid-sep`, RootHide mode)  
Scope: Phase 1 read-only live + binary research and Phase 2 design (zero shared source files edited).

---

## 1. Executive Summary

Passcode fails on hybrid iOS 27 for **three distinct, verified reasons**:

1. **The iOS 18 domestic software passcode shim (`l8localauth.dylib`) is installed but disarmed on the live device.**
   - `$JB/usr/lib/TweakInject/l8localauth.dylib` matches `device/localauthfix/l8localauth.dylib` and `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib` byte-for-byte (`sha256: b8bb641be511ad90ece67715605b9930b4d80848c8ea5c361ebb0ded8b20e23e`, `393568` bytes).
   - However, `$JB/.liter8-localauth` is **absent**: `set_aside_tweak_markers()` (`device/sshrd_provision.sh:1938-1952`) renamed it to `$JB/.liter8-localauth.pre-provision` (`Dec 18 04:40`).
   - With `.liter8-localauth` absent, `l8localauth.dylib` stays 100% dormant stock pass-through, `l8boot` (`device/boothelper/l8boot.c:799`) does not restart `coreauthd` (confirmed in `/var/mobile/jbboot.log`), and Settings/SpringBoard/coreauthd hit stock `24B156` -> `22H390` SEPOS under `ephemeral-storage=1` / `no-effaceable-storage=1`, where hardware passcode enrollment is unsupported.
2. **Two concrete `24B156` API/class renames break `l8localauth.dylib` even once `.liter8-localauth` is armed:**
   - **`LAPSPasscodeType` was removed and replaced by `LACPasscode`** (`LocalAuthenticationCore`), causing `l8_laps_passcode_type_from_store()` (`device/localauthfix/l8localauth.m:543`) to return `nil` and leaving `passcodeType` on both `LAPSPasscodePersistenceMCAdapter` and `LAPSCurrentPasscodeService` falling through to stock.
   - **`LAPSPasscodePersistenceMKBAdapter` changed `_verifyPasscode:options:` to `_verifyPasscode:contextRef:options:`** (plus added `verifyPasscode:contextRef:`, `verifyPasscode:userId:contextRef:`, and `*ForUserId:` lockout/attempt helpers), leaving `l8localauth.m:1359-1376` missing those entry points.
3. **Stale pre-hybrid passcode DB hazard on the live device:**
   - `$JB/var/mobile/Library/Preferences/com.liter8.passcode.db` (`96` bytes, `mobile:mobile`, mode `0600`, `Dec 18 11:05`) already exists on the device as a valid `L8PC` v1 `simple-6` record (`failed_attempts = 0`, `lockout_until_epoch = 0`).
   - Re-arming `$JB/.liter8-localauth` without checking or clearing this stale record causes `SpringBoard` to immediately boot locked (`l8_springboard.m:103`) requiring the Dec 18 passcode (recoverable over SSH via `rm "$JB/.liter8-localauth"` because `dropbear` is in `kHardDeny`).

**Recommended fix:** Reuse Liter8's exact iOS 18 domestic software passcode architecture (`device/localauthfix/l8localauth.dylib`), keeping kernel/SEP at `sls = 3` (`KernelHybridAKSPassthroughResolver`), updating `l8localauth.m` (+ host tests and payload rebuild) for the `24B156` `LACPasscode` and `LAPSPasscodePersistenceMKBAdapter` API changes while retaining full iOS 18 `22H390` backward compatibility, and coordinating clean opt-in arming + stale-DB handling before hardware validation.

---

## 2. How iOS 18 Liter8 Handles Passcode

Per `device/README.md:225-277` and `device/localauthfix/`:

- **Architecture:** Userspace, PPL-safe Objective-C `method_setImplementation` swizzling only (no inline C code hooks, no framework linkage beyond `Foundation`/`libSystem`, ad-hoc signed with zero entitlements, `-install_name @rpath/l8localauth.dylib` in RootHide mode).
- **Process scoping & kill-switch:** `device/localauthfix/l8localauth.plist:14-19` targets strictly `SpringBoard`, `Preferences`, and `coreauthd`. Every hook checks `l8_marker_enabled()` (`device/localauthfix/l8_hooking.h:105-116`): `<jbroot>/.liter8-localauth` (discovered via `l8_jbroot_from_dso()`) must be a regular non-symlink, root-owned, non-group/world-writable file. Removing it over SSH (`dropbear` is in `kHardDeny`, `device/launchdhook/lhook.c:138-144`) immediately restores stock pass-through without needing the passcode or a reboot.
- **Persistent verifier store (`device/localauthfix/l8_passcode_store.c`):**
  - Stores a 96-byte `L8PC` v1 record (`PBKDF2-HMAC-SHA256`, `100,000` iterations, 32-byte CSPRNG salt, constant-time `timingsafe_bcmp`, escalating failed-attempt backoff, atomic `O_NOFOLLOW` writes, `memset_s` scrubbing) at `<jbroot>/var/mobile/Library/Preferences/com.liter8.passcode.db`.
  - `coreauthd` skips the legacy `/var/mobile/...` fallback (`l8_passcode_store.c:76-78`) to avoid sandbox denials under `temporary-sandbox`.
- **Supporting modules:**
  - `l8_acm.m` (`LACACMHelper`, `LAClient`, `LACSExtractablePassword`) — AES-256-CTR + HMAC-SHA256 software credential sealing via `<jbroot>/var/mobile/Library/l8acm.master` (plus ephemeral key for `LACSExtractablePassword`).
  - `l8_acmpool.m` (`LACACMPoolInfo`) — daemon-side pool accounting override in `coreauthd`.
  - `l8_acmdaemon.m` (`ContextPluginACM`) — daemon-side credential read-back cache in `coreauthd`.
  - `l8_passcodematch.m` (`LAPSPasscode`) — per-process HMAC-SHA256 confirm-step equality in `Preferences`.
  - `l8_springboard.m` (`SBFMobileKeyBag`, `SBFMobileKeyBagState`, `SBFUserAuthenticationController`, `SBFDeviceLockOutController`, `SBBacklightController`, `SBUIPasscodeLockViewFactory`) — Lock Screen state, lockout/backoff, and dynamic keypad style.
  - `l8localauth.m` — `LAContext` ACM `-3 -> -5` translation when unset, `LACPasscodeHelper`/`LACPasscodeUserHelper`, `LAPSPasscodePersistence{MC,LA,CDP,MKB}Adapter`, `LAPSCurrentPasscodeService`, `LAPSPasscodeChangeAuthorizerDTOAdapter`, `LACDTORatchetManager`, `LACDTORatchetSEPStateParser` short-state guard (mirroring `device/coreauthfix/l8coreauth.m`), `MCProfileConnection`, and `DevicePINController`.
- **Boot / provisioning lifecycle:**
  - `device/sshrd_provision.sh:1768-1769` installs `l8localauth.{dylib,plist}` into `$JBROOT/usr/lib/TweakInject/`.
  - `device/sshrd_provision.sh:1938-1944` (`set_aside_tweak_markers`) renames `.liter8-localauth` to `.liter8-localauth.pre-provision` on every provision run (opt-in default).
  - `device/boothelper/l8boot.c:799` restarts `coreauthd` on every boot when `.liter8-localauth` is armed and trusted; `device/finalize.sh:2927-2930` does the same during finalization.
- **Interaction with `KernelHybridAKSPassthroughResolver` (`boot-hybrid-sep`):**
  - Cleanly matches the iOS 18 `--with-sep` separation of concerns: hardware keybag slot `0` stays disabled (`sls = 3`, `ss = 0x04000006`) for `securityd`, `keybagd`, `akd`, `accountsd`, `ctkd`, `BiomeFoundation`, and Octagon/CDP, while `l8localauth.dylib` enforces the domestic software passcode strictly in `SpringBoard`, `Preferences`, and `coreauthd`.
  - No conflict with `l8hybrid27.dylib` (`device/hybrid27fix/l8hybrid27.c`), which only bridges `sysctlbyname`, `AppleKeyStore` selector `12` scalar count, `IOMobileFramebuffer` selector `5`, and `AHSFirmwareReadyNotifier`.

*(Note: `device/acmucfix/l8acmuc.dylib` is not installed in `TweakInject` on the live device and is not part of the validated iOS 18 domestic passcode stack; `l8localauth.dylib` supersedes it via pure ObjC swizzling without global `com.apple.Foundation` injection.)*

---

## 3. Live Device Findings (SSH port 2249)

Active RootHide root: `$JB = /var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0`

| Check | Live Observation |
| --- | --- |
| `$JB/.liter8-localauth` | **Absent**; only `$JB/.liter8-localauth.pre-provision` exists (`Dec 18 04:40`). |
| `$JB/usr/lib/TweakInject/l8localauth.{dylib,plist}` | Present (`393568` / `703` bytes, `Dec 18 16:32`). `sha256sum` matches host `device/localauthfix/l8localauth.dylib` and `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib` (`b8bb641be511ad90ece67715605b9930b4d80848c8ea5c361ebb0ded8b20e23e`). |
| `$JB/var` layout | `var -> private/var`; `$JB/var/mobile/Library/Preferences` resolves to AppGroup `.jbroot-E8CAE29F5E2392B0/var/mobile/Library/Preferences`. |
| `$JB/var/mobile/Library/Preferences/com.liter8.passcode.db` | **Present** (`96` bytes, `mobile:mobile`, mode `0600`, `Dec 18 11:05`). Header bytes confirm valid `L8PC` v1, type `0` (`simple-6`), `pin_length = 6`, `iterations = 100000`, `failed_attempts = 0`, `lockout_until_epoch = 0` (salt/verifier not printed). |
| `$JB/var/mobile/Library/l8acm.master` | Absent (created lazily on first encode/seed when armed). |
| `lhook` / `lhook.deny` | `.lhook_autoenable` present, `.lhook_enabled` active (`Dec 19 17:35`). `coreauthd` is **not** in `kHardDeny` or `$JB/etc/lhook.deny`. `roothide.blacklist` absent. |
| `launchctl list` | `com.apple.CoreAuthentication.daemon` (`141`), `com.apple.SpringBoard` (`370`), `com.apple.mobile.keybagd` (`646`), `com.apple.securityd` (`134`), `com.apple.ctkd` (`257`), `com.apple.biometrickitd.pearl` (`155`). |
| `/var/mobile/jbboot.log` | Last boot shows `l8boot` restarted `lsd`, `iconservicesagent`, and `SpringBoard` — **not `coreauthd`** (because `.liter8-localauth` is absent). |
| Recent `Preferences` crashes (`180344`, `180354`) | Both are `SIGABRT` in `Metal`/`IOGPU`/`AGXMetalA12`/`VideoToolbox` (`CVPixelBufferMetalTextureBacking`), **unrelated** to passcode. No recent `coreauthd`/`keybagd`/`biometrickitd` crashes exist (one older `coreauthd-2026-12-17-111240.ips` was unreadable/empty on fetch). |
| `24B156` `com.apple.CoreAuthentication.daemon.plist` | Runs as `UserName = mobile` (`uid 501`), `GroupName = mobile`, sandbox `temporary-sandbox` with `AppleCredentialManagerUserClient`, `AppleKeyStoreUserClient`, `AppleMobileFileIntegrityUserClient`. |
| `lhook.c` sandbox grants | `device/launchdhook/lhook.c:104-108,437-456` issues `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, and `LITER8_SANDBOX_DATA_RW_TOKEN` (covering the secondary AppGroup `var` container). |

*(Secondary observation: `$JB/usr/bin/sha256sum /usr/lib/l8coreauth.dylib` returned `No such file or directory` even though `ls -la /usr/lib/l8*` lists `/usr/lib/l8coreauth.dylib` (`167152` bytes), likely RootHide path redirection on jbroot tools; verify in Phase 2 that `l8coreauth.dylib` is intact when needed. Also `l8localauth.m:1212-1236` already embeds an in-process `LACDTORatchetSEPStateParser` guard for `coreauthd`.)*

---

## 4. Binary Compatibility Audit: `device/localauthfix/` vs `24B156`

All 101 class/selector/type-encoding entries referenced across `device/localauthfix/` were dumped and checked against the `24B156` `arm64e` `dyld_shared_cache` (`141-10319-234.dmg`) and rootfs `ModuleACM.bundle` (`141-09290-223.dmg`). Result: **93 matched, 0 signature mismatches, 8 missing**.

### 4.1 Critical `24B156` Breaking Changes (Must Fix)

1. **`LAPSPasscodeType` removed -> renamed/moved to `LACPasscode` (`LocalAuthenticationCore`):**
   - `ipsw dyld str` finds zero occurrences of `LAPSPasscodeType` in `24B156`.
   - `LAPSPasscode` (`LocalAuthenticationEmbeddedUI`) now stores `LACPasscode *_type;`.
   - Disassembly of `-[LAPSPasscodePersistenceMCAdapter passcodeType]` (`0x24d484e8c`) loads `0x2681b9a28` (`_ptr._OBJC_CLASS_$_LACPasscode`).
   - `LACPasscode` exposes the exact same selectors expected by `l8localauth.m:542-572` and `l8localauth.m:316-326`: `+noneType`, `+numericFourDigitsType`, `+numericSixDigitsType`, `+numericCustomDigitsType`, `+alphanumericType`, and `-hasFixedLength`.
   - **Fix:** In `l8_laps_passcode_type_from_store()` (`l8localauth.m:543`), fall back to `objc_lookUpClass("LACPasscode")` when `objc_lookUpClass("LAPSPasscodeType")` returns `Nil`.

2. **`LAPSPasscodePersistenceMKBAdapter` verification & lockout selector drift (`LocalAuthenticationEmbeddedUI`):**
   - `_verifyPasscode:options:` (`l8localauth.m:1359`) is **removed** in `24B156`.
   - Disassembly confirms `24B156` call graph:
     - `verifyPasscode:` (`0x24d47fe74`) -> `verifyPasscode:userId:contextRef:` (`userId=nil, contextRef=nil`)
     - `verifyPasscode:contextRef:` (`0x24d47fe80`) -> `verifyPasscode:userId:contextRef:` (`userId=nil`)
     - `verifyPasscode:userId:contextRef:` (`0x24d47fe8c`) -> **`_verifyPasscode:contextRef:options:`** (`0x24d47ff24`, 6 args: `@@:@@@@`)
     - `isPasscodeLockedOut` (`0x24d47fdcc`) -> `isPasscodeLockedOutForUserId:` (`userId=nil`, 3 args: `B@:@`/`c@:@`)
     - `backoffTimeout` (`0x24d47fe3c`) -> `backoffTimeoutForUserId:` (`userId=nil`, 3 args: `@@:@`)
     - `failedPasscodeAttempts` (`0x24d47fe58`) -> `failedPasscodeAttemptsForUserId:` (`userId=nil`, 3 args: `@@:@`)
   - **Fix:** Keep all existing iOS 18 `22H390` hooks (`verifyPasscode:`, `_verifyPasscode:options:`, 0-arg lockout/backoff/attempts) and additionally hook:
     - `verifyPasscode:contextRef:` (`@@:@@`, 4 args)
     - `verifyPasscode:userId:contextRef:` (`@@:@@@`, 5 args)
     - `_verifyPasscode:contextRef:options:` (`@@:@@@@`, 6 args)
     - `isPasscodeLockedOutForUserId:` (`B@:@` / `c@:@`, 3 args)
     - `backoffTimeoutForUserId:` (`@@:@`, 3 args)
     - `failedPasscodeAttemptsForUserId:` (`@@:@`, 3 args)

### 4.2 Benign Removals (Alternative Selectors Still Present & Hooked)

| Class | Removed in `24B156` | Retained & Already Hooked |
| --- | --- | --- |
| `LAPSPasscodePersistenceMCAdapter` | `changePasscode:to:skipRecovery:error:`, `changePasscode:to:error:`, `verifyNewPasscodeMeetsPlatformRequirements:` | `changePasscode:to:enableRecovery:error:`, `verifyNewPasscodeMeetsPlatformRequirements:error:` |
| `SBFMobileKeyBag` | `unlockWithPasscode:error:` | `unlockWithOptions:error:`, `verifyWithOptions:error:` |
| `SBFMobileKeyBagState` | `isPermanentlyBlocked` | `permanentlyBlocked` |
| `LACDTORatchetManager` | `performArmRequestWithIdentifier:context:options:completion:` | `performArmRequestWithContext:options:completion:` |

### 4.3 Compatible Surfaces Verified in `24B156`

- `LAContext` (all 6 hooks), `LAClient` (`credentialEncodingSeedWithReply:`), `LACPasscodeHelper` (`isPasscodeSetForUser:error:`), `LACPasscodeUserHelper` (`isPasscodeSetForUser:error:`), `LACACMHelper` (`+encodeData:...`, `+decodeData:...`), `LACACMPoolInfo` (4 getters, `q@:`), `LACDTORatchetSEPStateParser` (4 parsers, `@@:@`; `0x14b` layout previously confirmed in `2026-12-19-hybrid27-sep-shims.md`), `LACSExtractablePassword` (`initWithData:error:`, `data:`, `data`), `LAPSPasscode` (`initWithPasscode:type:`, `initWithLocalizedPasscode:type:`, `isEqual:`), `LAPSPasscodePersistenceLAAdapter` (`canRemovePasscode:`), `LAPSPasscodePersistenceCDPAdapter` (`reportPasscodeDidChangeTo:passcodeType:completion:`), `LAPSCurrentPasscodeService` (`hasPasscode`, `passcodeType`), `LAPSPasscodeChangeAuthorizerDTOAdapter` (all 6 methods), `MCProfileConnection` (all 10 methods), `DevicePINController` (3 getters), `SBFUserAuthenticationController` (all 9 methods), `SBFDeviceLockOutController` (all 5 methods), `SBBacklightController` (`_startFadeOutAnimationFromLockSource:` with `int`), `SBUIPasscodeLockViewFactory` (3 class methods), `ContextPluginACM` (both methods).
- **New `24B156` Settings UI wrapper noted:** `PasscodeAndBiometricsSettings.framework` (`PABSPasscodeLockController`, `PABSBiometricController`, `PABSPasscode`) delegates directly to `LocalAuthenticationEmbeddedUI` (`LAPasscodeChangeService`, `LAPasscodeRemovalService`, `LAPSPasscodeChangeSystemBuilder`), `ManagedConfiguration`, and `Preferences`. Adding `strstr(name, "/PasscodeAndBiometricsSettings.framework/") != NULL` to `is_watched_image()` (`l8localauth.m:1539-1546`) is a clean safeguard, though `LAEUI` already matches `/LocalAuthentication`.

### 4.4 Additional Items to Watch During Hardware Testing (Not Proven Broken Yet)

1. `coreauthd` `LACPasscodeHelper -verifyPasscode:` (`long long`) and `LACPasscodeMKBHelper -verifyPasscodeUsingMKB:` (`long long`) — if any `24B156` caller checks passcode inside `coreauthd` via `LACPasscodeHelper` rather than `Preferences`' `LAPSPasscodePersistenceMKBAdapter`, those two methods will need domestic verification hooks too.
2. `LAPSPasscodeChangeController -_extractCSPasscode:completion:` and `LACSExtractablePassword -initWithContextRef:error:` — verify during live Turn On / Change / Turn Off whether `LAPSPasscode` still invokes `LACSExtractablePassword -initWithData:error:` or switches to `contextRef`.
3. `SBUIPasscodeLockViewFactory` style integers (`0=4-digit`, `1=6-digit`, `2=custom numeric`, `3=alphanumeric`) and `SBFMobileKeyBagState.lockState` (`2=Locked`) were measured on `22H390` and must be confirmed live on `24B156`.
4. `LAPSCurrentPasscodeService` `-backoffTimeout` / `-failedPasscodeAttempts` return `long long` in `24B156` (unhooked; delegates to `_persistence` = `MKBAdapter`, which returns `NSNumber *` and will be fully covered once `*ForUserId:` are hooked).
5. `l8_acm_load_master_locked()` / `l8_store_write_atomic_locked()` under RootHide `coreauthd` `temporary-sandbox` — verify zero sandbox denials opening `$JB/var/mobile/Library/Preferences/com.liter8.passcode.db` and `$JB/var/mobile/Library/l8acm.master` when `coreauthd` restarts under `lhook` (with `LITER8_SANDBOX_DATA_RW_TOKEN`).

---

## 5. Proposed Architectural Fix (Phase 2)

1. **Keep iOS 18 Liter8 architecture unchanged:**
   - Do **not** alter `KernelHybridAKSPassthroughResolver` (`boot-hybrid-sep` remains `sls = 3` unlocked/disabled for system daemons, matching `--with-sep` isolation).
   - Do **not** disable `kHardDeny` protections or modify `set_aside_tweak_markers()` fail-closed behavior in `device/sshrd_provision.sh` unless explicitly opted in.
   - Do **not** deploy `device/acmucfix/` (global `com.apple.Foundation` interposer is unnecessary and broader than needed).
2. **Files to update in Phase 2:**
   - `device/localauthfix/l8localauth.m`:
     - Update `l8_laps_passcode_type_from_store()` (`lines 542-572`) to check `objc_lookUpClass("LAPSPasscodeType")`, falling back to `objc_lookUpClass("LACPasscode")`.
     - Add hooks in `LAPSPasscodePersistenceMKBAdapter` (`lines 1347-1378`, plus matching IMPs near `lines 704-777` and globals near `lines 89-95`) for `verifyPasscode:contextRef:`, `verifyPasscode:userId:contextRef:`, `_verifyPasscode:contextRef:options:`, `isPasscodeLockedOutForUserId:`, `backoffTimeoutForUserId:`, and `failedPasscodeAttemptsForUserId:` (keeping all existing iOS 18 selectors intact).
     - Add `"/PasscodeAndBiometricsSettings.framework/"` to `is_watched_image()` (`lines 1531-1551`).
     - Extend the `LITER8_LOCALAUTH_TEST` harness in `l8localauth.m` to verify both `LAPSPasscodeType` (iOS 18) and `LACPasscode`-only (iOS 27) resolution, plus the 4 new `LAPSPasscodePersistenceMKBAdapter` verify paths and 3 `*ForUserId:` lockout paths, plus negative encoding-mismatch cases.
   - Rebuild `device/localauthfix/l8localauth.dylib` via `LITER8_JB_MODE=roothide ./device/localauthfix/build.sh` (and keep `rootless` build passing) and update staged `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib` if requested in Phase 2 deployment.
   - *(Optional, only if requested by operator)*: expose an explicit opt-in arming note/helper rather than making `.liter8-localauth` silently default-on in `sshrd_provision.sh` (`AGENTS.md`: optional features must not silently become mandatory/default-on).
3. **Safe Phase 2 live deployment & validation sequence:**
   - Back up or remove the stale Dec 18 `$JB/var/mobile/Library/Preferences/com.liter8.passcode.db` **before** arming `$JB/.liter8-localauth` so the device does not immediately lock with an unknown legacy PIN.
   - Deploy rebuilt `l8localauth.dylib` (`@rpath/l8localauth.dylib`, `0755 root:wheel`) to `$JB/usr/lib/TweakInject/l8localauth.dylib`.
   - Arm `touch "$JB/.liter8-localauth" && chown 0:0 "$JB/.liter8-localauth" && chmod 0644 "$JB/.liter8-localauth"`.
   - Restart `coreauthd`, `Preferences`, and `SpringBoard` (note: keep SSH session open for instant recovery via `rm "$JB/.liter8-localauth"`).
   - Discriminating hardware tests: Settings -> Face ID & Passcode -> Turn Passcode On (6-digit & 4-digit), Lock Screen prompt, wrong-PIN rejection + backoff, correct-PIN unlock, Change Passcode, Turn Passcode Off, verify `com.liter8.passcode.db` updates & `oslog` shows zero `l8localauth: ... not hooked` errors and zero `coreauthd` sandbox denials, then reboot and confirm `l8boot` restarts `coreauthd` and lock-on-boot persists cleanly.

---

## 6. Evidence & Unverified Matrix

| Claim | Evidence Level | Source |
| --- | --- | --- |
| `.liter8-localauth` is absent (`.pre-provision`), `l8localauth.dylib` matches repo SHA-256, `com.liter8.passcode.db` (`L8PC` v1 simple-6) exists from Dec 18, `coreauthd` not restarted by `l8boot` | **Observed (live device SSH)** | Port 2249 inspection, `/var/mobile/jbboot.log`, `launchctl list`, `od -tx1 -N 32` |
| `LAPSPasscodeType` removed and replaced by `LACPasscode` (`0x2681b9a28`) | **Observed (24B156 binary + disasm)** | `24B156` DSC `LocalAuthenticationEmbeddedUI`, `LocalAuthenticationCore` |
| `LAPSPasscodePersistenceMKBAdapter` replaced `_verifyPasscode:options:` with `_verifyPasscode:contextRef:options:` + `verifyPasscode:userId:contextRef:` and `*ForUserId:` wrappers | **Observed (24B156 binary + disasm)** | `24B156` DSC `LocalAuthenticationEmbeddedUI` (`0x24d47fdcc..0x24d47ff80`) |
| 93/101 remaining `l8localauth` selectors/encodings match `24B156`, 0 signature mismatches | **Observed (24B156 `ipsw class-dump` audit)** | `24B156` DSC + `141-09290-223.dmg` `ModuleACM.bundle` |
| End-to-end Settings Turn On / Change / Turn Off, CoverSheet unlock, `SBUIPasscodeLockViewFactory` styles, `coreauthd` sandbox access to AppGroup `var`, and `l8acm.master` creation on `24B156` | **Unverified on hardware** | Pending Phase 2 `l8localauth.m` patch, rebuild, stale-DB cleanup, arming `.liter8-localauth`, and interactive test on `iPhone11,6` `24B156`/`22H390` |
| `LACPasscodeHelper -verifyPasscode:` / `LACPasscodeMKBHelper -verifyPasscodeUsingMKB:` need in `coreauthd` | **Unverified on hardware** | Check `oslog` / auth failure paths during Phase 2 interactive test |
| Whether `/usr/lib/l8coreauth.dylib` is readable via RootHide path redirection (`sha256sum` reported missing) | **Unverified** | Verify directly via non-jbroot tool or check in Phase 2 |

---

## 7. Phase 2 Implementation Status (Completed — Host-Verified, Pending Live Deploy)

- Updated `device/localauthfix/l8localauth.m`:
  - `l8_laps_passcode_type_from_store()` checks `LAPSPasscodeType`, falling back to `LACPasscode` (`LocalAuthenticationCore`) when `LAPSPasscodeType` is absent (`24B156`).
  - Added `LAPSPasscodePersistenceMKBAdapter` hooks (preserving all existing iOS 18 hooks): `verifyPasscode:contextRef:`, `verifyPasscode:userId:contextRef:`, `_verifyPasscode:contextRef:options:`, `isPasscodeLockedOutForUserId:`, `backoffTimeoutForUserId:`, `failedPasscodeAttemptsForUserId:`.
  - Added `"/PasscodeAndBiometricsSettings.framework/"` to `is_watched_image()` (and mirrored in `test_gate_and_dyld()`).
  - Extended `LITER8_LOCALAUTH_TEST` (testing real macOS `LocalAuthenticationCore.LACPasscode` fallback for 6-digit / 4-digit / alphanumeric / `noneType`, dormancy and active right/wrong/5-attempt-lockout paths for all 6 new `MKBAdapter` selectors, and negative encoding-mismatch rejections for `_verifyPasscode:contextRef:options:` and `isPasscodeLockedOutForUserId:`).
- Rebuilt with `LITER8_JB_MODE=roothide bash device/localauthfix/build.sh` (`exit=0`) and staged `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib` (`0755`, `411616` bytes, universal `arm64 arm64e`, `-install_name @rpath/l8localauth.dylib`, `Identifier=com.liter8.l8localauth`, `flags=0x2(adhoc)`, 0 entitlements, 0 forbidden strings/links):
  - SHA-256: `4a4af884545724b2e768b77795bec1acedc1fbbaaab5eaee7d8510f27cb51501`
  - Tests: `l8localauth` host suite passed; `l8_acm` rootless and roothide host suites passed.
- **Live device NOT mutated:** existing `$JB/var/mobile/Library/Preferences/com.liter8.passcode.db` (`Dec 18 11:05`, 96B `L8PC` v1 simple-6) was left untouched pending user confirmation before arming `$JB/.liter8-localauth`.
- **Still unverified on live hardware:** deploying the rebuilt `l8localauth.dylib`, handling the stale DB, arming `$JB/.liter8-localauth`, restarting `coreauthd`/`Preferences`/`SpringBoard`, interactive Turn On / Lock / Unlock / Change / Turn Off / reboot persistence, `coreauthd` AppGroup `var` access, and whether `LACPasscodeHelper -verifyPasscode:` / `LACPasscodeMKBHelper -verifyPasscodeUsingMKB:` require hooks on `24B156`.
