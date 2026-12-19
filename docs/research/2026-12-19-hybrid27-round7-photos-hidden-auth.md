# Hybrid iOS 27 (24B156 on 22H390) Round 7: Photos Hidden / Recently Deleted Auth Research

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`, A12 `T8020`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (RootHide `.jbroot-<HEX>`)  
Scope: Phase 1 read-only live + binary investigation (zero source files edited).

---

## 1. Executive Summary

Tapping **Hidden** or **Recently Deleted** in `Photos` does nothing because of a **daemon-side gap in `l8localauth.dylib` inside `coreauthd`**, not because `l8localauth.dylib` is missing or disarmed:

1. **Primary root cause:** `.liter8-localauth` **is armed**, `l8localauth.dylib` (Phase 2 build) **is loaded into `coreauthd`**, and `com.liter8.passcode.db` (`L8PC` v1 `simple-6`) **is set** — yet `coreauthd` still delegates `LAPolicyDeviceOwnerAuthentication` (`2`) preflight and evaluation straight to hardware `ACMContextVerifyPolicyEx` (`AppleCredentialManager` `cmd(3)`), which fails with `Code=-1000` / ACM status **`-3`** because `boot-hybrid-sep` keeps hardware keybag slot `0` unloaded (`sls = 3`).
2. **Why `Photos` silently does nothing:** `Photos` does not load `l8localauth.dylib` (`l8localauth.plist` targets only `SpringBoard`, `Preferences`, and `coreauthd`). `-[PXSystemAuthenticationTypeObserver _calculateAuthenticationType]` calls `[LAContext canEvaluatePolicy:2 error:&err]`, receives `NO` with `Code=-1000` / ACM `-3`, and classifies the device as `authenticationType = 1` (none). When Hidden or Recently Deleted is tapped, `-[PXContentPrivacyController _performUserAuthenticationWithTitle:...]` sees `authenticationType == 1`, logs that authentication is not possible, and returns immediately without calling `evaluatePolicy:` or showing any prompt. Even calling `evaluatePolicy:2` directly fails with the same `Code=-1000` / ACM `-3` inside `coreauthd`.
3. **Separate live `coreauthd` crash bug found (`device/localauthfix/l8_acmdaemon.m`):** `coreauthd-2026-12-19-194109.ips` crashed with `SIGABRT` (`-[NSXPCEncoder _checkObject:]`) because `l8_daemon_credentialOfType` (`l8_acmdaemon.m:84-92,115`) replies with a `LACSecureData` instance (`NSObject` subclass without `NSCoding`), whereas `LocalAuthentication`'s XPC reply signature for `credentialOfType:reply:` expects `NSData *`.

---

## 2. Live Device Findings (SSH port 2257, read-only)

| Check | Live Observation |
| --- | --- |
| `$JB/.liter8-localauth` | **Present** (`0` bytes, `root:wheel`, `0644`, `Dec 19 19:37`). |
| `$JB/usr/lib/TweakInject/l8localauth.dylib` | Present (`411616` bytes, `Dec 19 19:36`), SHA-256 `4a4af884545724b2e768b77795bec1acedc1fbbaaab5eaee7d8510f27cb51501` (matches rebuilt Phase 2 repo binary). |
| `$JB/usr/lib/TweakInject/l8localauth.plist` | Present (`703` bytes); `Executables` = `SpringBoard`, `Preferences`, `coreauthd` (**not** `Photos`). |
| `$JB/var/mobile/Library/Preferences/com.liter8.passcode.db` | **Present** (`96` bytes, `mobile:mobile`, `0600`, `Dec 19 19:41`). First 32 bytes confirm `L8PC` v1, type `0` (`simple-6`), `pin_length = 6`, `iterations = 100000`, `failed_attempts = 0`, `lockout_until_epoch = 0` (salt/verifier omitted). |
| `$JB/var/mobile/Library/l8acm.master` | **Present** (`32` bytes, `mobile:mobile`, `0600`, `Dec 19 19:41`). |
| `lhook` / `lhook.deny` / `roothide.blacklist` | `.lhook_autoenable` & `.lhook_enabled` active (`Dec 19 19:40`). `lhook.deny` lists only `irisind`, `irisin-install`, `irisin-cli`. `etc/roothide.blacklist` absent. `com.roothide.RootHideConfig.plist` has `whitelistMode = true` (`RootHide/RootHideConfig.plist` lists only `com.lemon.lvoverseas`), which did not block `coreauthd` (confirmed below). |
| `l8boot` restart in `/var/mobile/jbboot.log` | `l8boot: restarted coreauthd (pid 135) so its tweaks load` (latest boot entry). |
| `coreauthd` loaded image proof | `coreauthd-2026-12-19-194109.ips` `usedImages[7]` = `$JB/usr/lib/TweakInject/l8localauth.dylib`. Current `launchctl list` shows `523 -6 com.apple.CoreAuthentication.daemon` (last exit `-6` / `SIGABRT` from the `19:41:09` crash). |
| `Photos` (`pid 2837`) | Running normally; `com.apple.mobileslideshow.plist` contains no disabling privacy key. No `Photos` crash after `17:39:23` (unrelated earlier crash). |
| `LocalAuthenticationUIService` | Present at `/Applications/LocalAuthenticationUIService.app` and launch angel `com.apple.LocalAuthenticationUIService` (`status 0`, idle). |

### Ephemeral `LAContext` API probe + `coreauthd[523]` `oslog` (all temp files removed via SFTP)

Compiled a minimal read-only probe linking `Foundation` + `LocalAuthentication` (`arm64e`, ad-hoc signed, executed from `$JB/tmp/` and immediately deleted; earlier `/tmp` and `/var/tmp` staging attempts were also deleted and verified absent via SFTP `ls`):

- `canEvaluatePolicy(LAPolicyDeviceOwnerAuthenticationWithBiometrics = 1)` -> **`NO`**  
  `Error Domain=com.apple.LocalAuthentication Code=-1000 "ACM verification of DeviceOwnerAuthenticationWithBiometrics on ACMContext 0 failed: -3"`
- `canEvaluatePolicy(LAPolicyDeviceOwnerAuthentication = 2)` -> **`NO`**  
  `Error Domain=com.apple.LocalAuthentication Code=-1000 "ACM verification of DeviceOwnerAuthentication on ACMContext 0 failed: -3"`
- `ctx.biometryType` -> **`2`** (`LABiometryTypeFaceID`)
- `evaluatePolicy(2, interactionNotAllowed=YES)` -> **`NO`**  
  `Error Domain=com.apple.LocalAuthentication Code=-1000 "ACM verification of DeviceOwnerAuthentication on ACMContext 0 failed: -3"`
- Matching `coreauthd[523]` `oslog` (`rid:409`, `rid:410`, `rid:413`):
  - `canEvaluatePolicy` sends `evaluatePolicy:<1|2> options:{ 1000 = 1; ... } uiDelegate:0`.
  - `coreauthd` runs `ACMLib: ACMContextVerifyPolicyEx` -> `performCommand: cmd(3) on CS[0] -> ok.` -> logs `Code=-1000 "ACM verification of ... on ACMContext 0 failed: -3"`.
  - Also logs `BKDevice::identitiesDatabaseHashForUser: -> (null), error:Error Domain=com.apple.BiometricKit Code=1`.

---

## 3. Binary Trace (`24B156` DSC + OS DMG)

### 3.1 `PhotosUICore` (`PXSystemAuthenticationTypeObserver` & `PXContentPrivacyController`)

- `-[PXSystemAuthenticationTypeObserver _calculateAuthenticationType]` (`0x1b49828e0`):
  - Calls `[LAContext canEvaluatePolicy:2 error:&err]` (`mov w2, #0x2` at `0x1b4982b10`, call at `0x1b4982b14`).
  - Checks `LAErrorDomain` (`0x1b4982b40`) and `err.code == -5` (`cmn x26, #0x5` at `0x1b4982b5c`).
  - On `NO` (including `Code=-1000` / ACM `-3`), logs `"[SystemAuthenticationObserver] Passcode/password not available or error encountered while trying to determine. Error: %@"` (`0x1b4982b9c`) and returns `authenticationType = 1` (`mov w22, #0x1` at `0x1b4982bb4`).
  - On `YES`, returns `authenticationType = 2` (`mov w22, #0x4` is overridden when `forced == 0` -> `0x1b4982bd0` sets `w22 = 2`).
- `-[PXSystemAuthenticationTypeObserver _currentlyAvailableBiometryType]` (`0x1b4982808`):
  - Calls `[LAContext canEvaluatePolicy:1 error:&err]` (`mov w2, #0x1` at `0x1b4982838`). On `NO`, returns `LABiometryTypeNone` (`0`).
- `-[PXContentPrivacyController _performUserAuthenticationWithTitle:...]` (`0x1b4eb29a0`):
  - Reads `self.authenticationType` (`0x1b4eb2c40`). If `authenticationType == 1`, logs `"PrivacyController [%{public}@]: LocalAuthentication not possible because the device has no biometrics or passcode/password set at all."` (`0x1b4eb2c90`) and returns immediately without calling `evaluatePolicy:`.
  - Otherwise calls `[LAContext evaluatePolicy:2 options:... reply:...]` (`mov w2, #0x2` at `0x1b4eb2e48`).

### 3.2 `coreauthd` / `ModuleACM` / `MechPasscode` / `LocalAuthenticationCore`

- `l8localauth.m` currently hooks `LACPasscodeHelper` / `LACPasscodeUserHelper` `-isPasscodeSetForUser:error:` (returning `YES` when `com.liter8.passcode.db` is set), `LACDTORatchetManager`, `LACDTORatchetSEPStateParser`, `LACACMPoolInfo`, `LACACMHelper`, `LAClient`, and `ContextPluginACM` (`setCredential:` / `credentialOfType:`).
- `l8localauth.m` **does not hook** `ContextPluginACM -evaluatePolicy:options:uiDelegate:request:reply:` or `LACPasscodeHelper -verifyPasscode:` / `-passcodeType` / `-passcodeScreenStyleWithPolicy:options:darkInterface:`.
- `MechPasscode.bundle`:
  - `-[MechanismPasscode isAvailableForPurpose:error:]` (`0x2ea0`) calls `[[LACPasscodeHelper sharedInstance] isPasscodeSetForUser:userId error:error]` (`0x2f04`) — already hooked by `l8localauth.dylib`.
  - `-[MechanismPasscode _verifyPasscode:]` (`0x4690`) calls `[[LACPasscodeHelper sharedInstance] verifyPasscode:req]` (`0x4738`) — **not yet hooked** by `l8localauth.dylib`.
- `LAContext` hook in `l8localauth.m:168-171` (`l8_should_translate_lacontext`) only activates when `!l8_passcode_store_is_set()` and never runs in client apps such as `Photos`.

### 3.3 `coreauthd-2026-12-19-194109.ips` Crash (`l8_acmdaemon.m`)

- Crash at `19:41:09` (`pid 379`, `daemon-serial-queue`, `SIGABRT`):
  `-[NSXPCEncoder _checkObject:]` <- `_sendReplyArgumentsOnly` <- `coreauthd + 54292` (`-[Context credentialOfType:originator:reply:]`) <- `l8_daemon_credentialOfType + 492` (`l8localauth.dylib + 62692`).
- `LocalAuthentication.framework` defines the XPC reply block signature as `v24@?0@"NSData"8@"NSError"16`.
- `coreauthd + 0x10000d3fc` forwards the object returned by `ContextPluginACM -credentialOfType:originator:reply:` directly to the XPC reply block.
- In `24B156`, `LACSecureData` inherits directly from `NSObject` (not `NSData`, and no `NSSecureCoding`), so `l8_acmdaemon_secure_data()` (`l8_acmdaemon.m:84-92,115`) triggers an uncaught `NSInvalidArgumentException` over XPC.

---

## 4. Phase 2 Proper Fix Design (Owning Layer: `coreauthd` inside `l8localauth.dylib`)

**Do NOT add `Photos` to `l8localauth.plist`.** Fixing the owning daemon (`coreauthd`) fixes `Photos` Hidden / Recently Deleted **and** every other `LAContext` client (`Notes`, `Passwords`, `Safari`, etc.) without broadening injection.

1. **Fix `l8_acmdaemon.m` XPC crash (`device/localauthfix/l8_acmdaemon.m`):**
   - Return `[NSData dataWithBytes:blob length:len]` (or verify internal-only vs XPC callers in `ModuleACM`) instead of `LACSecureData` so `NSXPCEncoder` encodes `credentialOfType:reply:` without aborting `coreauthd`.
   - Confirm in host tests with an `NSObject`-only mock `LACSecureData` that `l8_daemon_credentialOfType` returns `NSData`.
2. **Support domestic `LAPolicyDeviceOwnerAuthentication` (`2`) in `coreauthd` (`device/localauthfix/l8localauth.m` / new `l8_passcode_daemon.m` helper or `l8_acmdaemon.m`):**
   - When `l8_is_coreauthd_process() && l8_marker_enabled() && l8_passcode_store_is_set()`:
     - Hook `ContextPluginACM -evaluatePolicy:options:uiDelegate:request:reply:` (verify exact selector encoding in `ModuleACM` first):
       - For **preflight / non-interactive** `policy == 2` (`options[@1000]` truthy, i.e., `LAOptionNotInteractive` used by `canEvaluatePolicy:2`): succeed with `@{}` (and `nil` error), without touching hardware ACM. Leave `policy == 1` (`WithBiometrics`) failing (no domestic Face ID enrollment; translate ACM `-3` to `-7` `LAErrorBiometryNotEnrolled` or preserve fail-closed behavior so `PXSystemAuthenticationTypeObserver` selects passcode `2`, not Face ID).
       - For **interactive** `policy == 2` (with `uiDelegate` present, `options[@1000]` absent/false): inspect `MechanismManagerACM` / `MechanismUI` / `MechanismPasscode` in Phase 2 so `coreauthd` constructs a `MechanismUI` wrapping `MechanismPasscode` (presenting the real native `LocalAuthenticationUIService` passcode sheet), instead of letting `ACMContextVerifyPolicyEx` fail with `-1000` / ACM `-3`.
     - Hook `LACPasscodeHelper`:
       - `-verifyPasscode:` (verify exact `long long` return codes via disassembly of `-[LACPasscodeHelper verifyPasscode:]` and `-[MechanismPasscode enterPassphrase:reply:]` in Phase 2): delegate to `l8_passcode_store_verify()` against the single authoritative `com.liter8.passcode.db` store (keeping PBKDF2 constant-time verification and escalating backoff, and verifying `coreauthd` `temporary-sandbox` read/write access via `LITER8_SANDBOX_DATA_RW_TOKEN`).
       - `-passcodeType` / `-passcodeScreenStyleWithPolicy:options:darkInterface:` (optional if stock defaults mismatch the stored 4/6/custom/alphanumeric passcode type).
   - Keep `l8localauth.plist` unchanged (`SpringBoard`, `Preferences`, `coreauthd` only). Keep dormant pass-through 100% intact when `.liter8-localauth` is absent or `com.liter8.passcode.db` is unset.
   - Check `l8_should_translate_lacontext()` when `!l8_passcode_store_is_set()` in `coreauthd` as well so `canEvaluatePolicy:2` reports `-5` (`LAErrorPasscodeNotSet`) cleanly when no domestic passcode is configured (Wait: clients without `l8localauth` currently see `-1000` when unset; optional clean follow-up in `ContextPluginACM`).
3. **Fresh-install & deployment integration (already wired, just rebuild & stage):**
   - `device/localauthfix/build.sh` (both `LITER8_JB_MODE=roothide` and `rootless`), updating staged `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib` (and rootless `device/payload/` if applicable).
   - Existing pipeline already handles fresh installs: `device/fetch_payloads.sh:1129,1138,1603` -> `device/sshrd_provision.sh:1768-1769,1805-1806` -> `device/sshrd_hybrid_transplant.sh:1544,1548` (arms `.liter8-localauth` cleanly when no pre-existing DB is present) -> `l8boot` / `device/finalize.sh:3152` (restarts `coreauthd` when armed).
   - Extend `LITER8_LOCALAUTH_TEST` in `device/localauthfix/l8localauth.m` (or dedicated test) for: `l8_acmdaemon` `NSData` reply type, `ContextPluginACM` preflight `policy == 2` vs `policy == 1` vs dormant/unset, and `LACPasscodeHelper -verifyPasscode:` right/wrong/lockout codes.

### Files to Edit in Phase 2
- `device/localauthfix/l8_acmdaemon.m` (fix `LACSecureData` -> `NSData` reply crash; optionally keep `ContextPluginACM` hooks together)
- `device/localauthfix/l8localauth.m` (add `ContextPluginACM -evaluatePolicy:...` + `LACPasscodeHelper -verifyPasscode:` / style hooks + host tests)
- `device/localauthfix/l8_hooking.h` (only if a new module entry point is split out)
- Rebuild `device/localauthfix/l8localauth.dylib` and stage `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib` (and rootless payload if rebuilding both)
- *(No changes needed to `l8localauth.plist`, `fetch_payloads.sh`, `sshrd_provision.sh`, `sshrd_hybrid_transplant.sh`, or `finalize.sh`.)*

---

## 5. Evidence & Unverified Matrix

| Claim | Evidence Level | Source |
| --- | --- | --- |
| `.liter8-localauth` armed, Phase 2 `l8localauth.dylib` SHA-256 matches & loaded in `coreauthd`, `com.liter8.passcode.db` (`L8PC` v1 simple-6) + `l8acm.master` exist | **Observed (live device SSH)** | Port 2257, `sha256sum`, `jbboot.log`, `coreauthd-2026-12-19-194109.ips` |
| `canEvaluatePolicy(1)`, `canEvaluatePolicy(2)`, and `evaluatePolicy(2, interactionNotAllowed=YES)` all fail with `Code=-1000` / ACM `-3` | **Observed (live device probe + `oslog`)** | Ephemeral `LAContext` probe + `coreauthd[523]` `oslog` (`rid:409,410,413`) |
| `PXSystemAuthenticationTypeObserver` maps failed `canEvaluatePolicy:2` to `1`, and `PXContentPrivacyController` returns early without prompting | **Observed (`24B156` binary disasm)** | `PhotosUICore` `0x1b49828e0`, `0x1b4eb29a0` |
| `l8_daemon_credentialOfType` crashed `coreauthd` (`SIGABRT`) by returning non-`NSCoding` `LACSecureData` to XPC reply expecting `NSData` | **Observed (live crash + `24B156` binary)** | `coreauthd-2026-12-19-194109.ips`, `LocalAuthentication` XPC sig, `LACSecureData` class dump |
| `MechanismPasscode` uses `LACPasscodeHelper -isPasscodeSetForUser:error:` and `-verifyPasscode:` | **Observed (`24B156` binary disasm)** | `MechPasscode` `0x2ea0`, `0x4690` |
| Exact `LACPasscodeHelper -verifyPasscode:` return enum, `ContextPluginACM` interactive `MechanismUI` construction, `LocalAuthenticationUIService` presentation on `24B156`, and `coreauthd` write access to `com.liter8.passcode.db` during failed attempts | **Unverified — Phase 2** | Pending `24B156` disassembly of `LACPasscodeHelper`/`MechanismManagerACM` and live interactive test unlocking Photos Hidden / Recently Deleted |
