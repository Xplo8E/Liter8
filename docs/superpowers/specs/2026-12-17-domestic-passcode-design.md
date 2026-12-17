# Domestic Software Passcode Support Design (iOS 18.7.12 `22H390` & iOS 27)

**Date:** 2026-12-17
**Base HEAD:** `506eb73`
**Target Hardware/Firmware:**
- Primary live target: iPhone XS Max (`iPhone11,6`, `d331pap`, A12, iOS 18.7.12 `22H390`) booted with `--with-sep` (live SEPOS, real Apple activation, iCloud working).
- Must not regress: iPhone 11 (`iPhone12,1`, `n104ap`, A13, iOS 27 SEP-less).

## 1. Intent & Why

On Liter8 boots (both SEP-less and `--with-sep`), `/private/var` runs without APFS Content Protection (`content-protect` removed, `no-effaceable-storage=1`, `ephemeral-storage=1`), System Keybag slot `0` stays unloaded (`sls=3`, `noPin|beenUnlocked`), and `KernelCredentialManagerResolver` stubs `AppleSEPCredentialManager` in both `kernel-boot-jit` and `kernel-boot-sep`. Hardware SEP passcode enrollment therefore fails (`ACM verification failed: -3`), and `coreauthd` crashes in `-[LACDTORatchetSEPStateParser gracePeriodStateFromState:]` on empty SEP ratchet data.

This design implements a **domestic software-backed passcode** (Approach C: Hybrid) that provides:
1. Native Settings (`Preferences`) **Turn Passcode On**, **Change Passcode**, and **Turn Passcode Off** flows on both iOS 18 (`22H390`) and iOS 27.
2. Native Lock Screen (`SpringBoard` / `CoverSheet`) passcode prompt and unlock verification.
3. Scoped `LocalAuthentication` (`LAContext` / `coreauthd`) compatibility without breaking `--with-sep` iCloud, Keychain, Octagon/CDP, Sileo, or SSH.
4. Zero-lockout emergency recovery via a root-owned marker file.

## 2. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A. Full ACM Wire Emulation (`l8acmuc` + `l8localauth`)** | Emulate 26+ `ACMLib` IOKit commands in `l8acmuc` + `coreauthd` RAM store + global `Foundation` injection. | High ABI fragility across iOS 18/27; `l8acmuc` is an incomplete stub with UAF/port-aliasing bugs; global `MCProfileConnection.isPasscodeSet = YES` conflicts with `--with-sep` `akd`/`accountsd`/`cdpd`/`ctkd`; still lacks SpringBoard Lock Screen prompting. | **Rejected** |
| **B. Pure Legacy `FakePass` Tweak** | Hook `DevicePINController` + `SBFMobileKeyBag` + `SBFUserAuthenticationController` with `CC_SHA512` plist. | Weak single-pass SHA-512; breaks on iOS 18/27 Settings because iOS 18+ routes through `LAPSPasscode*` + `LACDTORatchetManager` DTO authorizer; lacks `coreauthd` crash fix and `LAContext` handling. | **Rejected** |
| **C. Hybrid Domestic Passcode (Selected)** | Hardened `l8localauth` (scoped to `SpringBoard`, `Preferences`, `coreauthd`) + PBKDF2-HMAC-SHA256 store + dual iOS 18/27 Settings (`LAPSPasscode*` + `MCProfileConnection` + `DevicePINController`) + native SpringBoard CoverSheet unlock + `l8coreauth` `gracePeriodStateFromState:` crash fix + strict `--with-sep` daemon isolation. | Cleanly isolates `akd`/`accountsd`/`ctkd`/`mobileactivationd`/`securityd`/`keybagd`/`Sileo`; zero C inline hooks (PPL-safe on `22H390`); zero `NSZombieEnabled` leak; persistent across reboots; instant SSH recovery. | **Selected** |

## 3. Non-Negotiable Safety & Security Constraints

1. **Zero Lockouts / Instant SSH Recovery:**
   - Gated strictly by `/private/var/jb/.liter8-localauth` (`lstat`, `S_ISREG`, `st_uid == 0`, `!(st_mode & (S_IWGRP | S_IWOTH))`).
   - When the marker is absent, `l8localauth` is **100% dormant**: zero `NSZombieEnabled`, zero state mutation, pure stock pass-through.
   - Deleting `/private/var/jb/.liter8-localauth` over SSH (`dropbear` is in `lhook.c` `kHardDeny`) immediately disables domestic locking in `SpringBoard` on the next auth/lock check (even if already locked) and restores stock behavior.
2. **Process Scoping & `--with-sep` Isolation:**
   - `l8localauth.plist` targets `Executables: ["SpringBoard", "Preferences", "coreauthd"]` instead of global `com.apple.Foundation`.
   - `akd`, `accountsd`, `Setup`, `ctkd`, `mobileactivationd`, `cdpd`, `securityd`, `keybagd`, `Sileo`, and third-party apps are NEVER injected with `l8localauth` and NEVER see fabricated `isPasscodeSet == YES` or locked `MKBKeyStoreDevice` state.
   - `keybagd` and kernel AKS slot `0` remain `sls=3` (`noPin|beenUnlocked`), preserving APFS Content Protection stability and `--with-sep` iCloud/Keychain/Octagon.
3. **PPL Compatibility (`22H390`):**
   - `22H390` has no `kernel-codesign-invalid` patch; all hooks MUST use Objective-C `method_setImplementation` (no `MSHookFunction` / executable page patching).
4. **Cryptographic & Memory Hygiene:**
   - Passcode verifiers stored using **PBKDF2-HMAC-SHA256** (`CCKeyDerivationPBKDF`, `100,000` iterations, 32-byte CSPRNG salt, 32-byte derived key, constant-time `timingsafe_bcmp`).
   - **Never store plaintext passcodes** on disk or retained in ObjC associated objects (`memset_s` to scrub all temporary passcode buffers).
   - Atomic file writes (`O_CREAT | O_EXCL | O_NOFOLLOW`, `fchmod(0600)`, `fsync`, `rename`), validated on read (`O_NOFOLLOW`, `S_ISREG`, `st_uid == 501 || st_uid == 0`, `!(st_mode & (S_IWGRP | S_IWOTH))`).
   - Rate-limiting backoff on failed unlock attempts (e.g., 5 free attempts, then escalating 5s/15s/30s/60s backoff, never permanent wipe), immediately cleared when `.liter8-localauth` is removed.
5. **Thread Safety & Encoding Guards:**
   - All swizzle installations use `dispatch_once` / atomic CAS (no TOCTOU races overwriting `gOriginal*`).
   - Every swizzle verifies exact method arity and return/argument type encoding before replacing IMPs.

## 4. Component Architecture

### 4.1 `device/localauthfix/l8_passcode_store.h` & `.c` (New Pure-C Core)
- **File path:** `/var/mobile/Library/Preferences/com.liter8.passcode.db` (overridable via `L8_PASSCODE_STORE_PATH` for host unit tests).
- **Binary format (`L8PC`, version 1, fixed 96 bytes):**
  - `char magic[4]` (`"L8PC"`)
  - `uint32_t version` (`1`)
  - `uint32_t passcode_type` (`0` = simple 6-digit, `1` = simple 4-digit, `2` = custom numeric, `3` = custom alphanumeric)
  - `uint32_t pin_length` (`4`, `6`, or `0` for variable)
  - `uint32_t iterations` (`100000`)
  - `uint32_t failed_attempts`
  - `int64_t lockout_until_epoch`
  - `uint8_t salt[32]`
  - `uint8_t verifier[32]`
- **API:**
  - `l8_passcode_store_is_set(void)`
  - `l8_passcode_store_get_meta(uint32_t *out_type, uint32_t *out_len, uint32_t *out_failed, int64_t *out_lockout_until)`
  - `l8_passcode_store_set(const char *passcode, size_t len, uint32_t passcode_type, uint32_t pin_length)`
  - `l8_passcode_store_verify(const char *passcode, size_t len, int64_t now_epoch, uint32_t *out_remaining_backoff)` -> returns `L8_PC_OK (0)`, `L8_PC_WRONG (1)`, `L8_PC_LOCKED_OUT (2)`, `L8_PC_NOT_SET (3)`, `L8_PC_ERR (-1)`
  - `l8_passcode_store_clear(void)`
- **Host self-tests:** Round-trip set/verify/wrong/backoff/clear, constant-time mismatch, symlink rejection, bad-permissions rejection, truncated/corrupt file fail-closed, `memset_s` scrubbing.

### 4.2 `device/localauthfix/`: Hardened `l8localauth.dylib`
- **Remove `setenv("NSZombieEnabled", "1", 1)` completely.**
- **Fix all audited defects:**
  - Replace all non-atomic `atomic_load`/`atomic_store` swizzle guards with `dispatch_once` or `atomic_compare_exchange_strong`.
  - Fix bad `c@:...` encodings in `l8_passcodematch.m` and replace plaintext `NSString` retention with per-process random-keyed HMAC-SHA256 comparison.
  - Fix `l8_acm_core.c` `memset_s` and integer overflow checks.
  - Keep `l8_hooking.h` single-source-of-truth (remove duplicate helpers in `l8localauth.m`).
- **Process-scoped behavior (strictly gated by `l8_marker_enabled()`):**
  1. **`Preferences` (Settings):**
     - Hook `LACDTORatchetManager` (`performArmRequestWithIdentifier:context:options:completion:` on iOS 18 AND `performArmRequestWithContext:options:completion:` on iOS 27) and `LAPSPasscodeChangeAuthorizerDTOAdapter` (`_authorizePasscodeChangeWithCompletion:`, `_authorizeOperationWithIdentifier:options:completion:`) to succeed cleanly without hitting stubbed hardware ACM `-3`.
     - Hook `LACPasscodeHelper` (`isPasscodeSetForUser:error:`), `LAPSPasscodePersistenceMCAdapter` (`hasPasscode`, `changePasscode:to:enableRecovery:error:`), `LAPSPasscodePersistenceMKBAdapter` (`verifyPasscode:`, `_verifyPasscode:options:`), `LAPSCurrentPasscodeService` (`hasPasscode`), and `MCProfileConnection` (`isPasscodeSet`, `passcode:meetsCurrentConstraintsOutError:`, `changePasscodeFrom:to:outError:`, `changePasscodeFrom:to:skipRecovery:outError:`, plus iOS 27 `passcodeContext:` / `changePasscodeWithOldPasscodeContext:` variants) to read/write/verify/clear `l8_passcode_store` and notify `SpringBoard` via `notify_post("com.liter8.passcode.changed")`.
     - Hook `DevicePINController` (`pinLength`, `isNumericPIN`, `simplePIN`) as fallback for legacy PIN sheets.
     - Keep `LAContext` `-3 -> -5` translation when domestic passcode is unset.
  2. **`SpringBoard` (Lock Screen CoverSheet):**
     - New `l8_springboard.m` (replaces non-functional unscoped `l8_lockstate.m`):
     - Track `gDomesticUnlocked` (`BOOL`, initialized `NO` at launch if domestic passcode is set; updated on `com.liter8.passcode.changed` Darwin notification).
     - Hook `SBFMobileKeyBag` (`unlockWithOptions:error:`, `unlockWithPasscode:error:`, `hasPasscodeSet`), `SBFMobileKeyBagState` (`lockState`, `isEffectivelyLocked`, `backOffTime`, `failedAttemptCount`, `isPermanentlyBlocked`, `shouldWipe`), `SBFUserAuthenticationController` (`isAuthenticated`, `isAuthenticatedCached`, `hasPasscodeSet`, `revokeAuthenticationImmediatelyForPublicReason:`, `revokeAuthenticationIfNecessaryForPublicReason:`), `SBFDeviceLockOutController` (`isTemporarilyBlocked`, `isPermanentlyBlocked`), and `SBBacklightController` (`_startFadeOutAnimationFromLockSource:`) / `SBLockScreenManager` (`lockUIFromSource:withOptions:`).
     - Every hook checks `l8_marker_enabled() && l8_passcode_store_is_set()` dynamically; if either is false, forwards 100% to original IMP (instant emergency unlock if marker removed over SSH!).
  3. **`coreauthd`:**
     - Hook `LACPasscodeHelper` (`isPasscodeSetForUser:error:`) to reflect `l8_passcode_store_is_set()` when `.liter8-localauth` is armed.
     - Hook `LAContext` / `LACDTORatchetManager` cleanly without RAM-only `gStored` desync.

### 4.3 `device/coreauthfix/l8coreauth.m`: Fix Live `22H390` `coreauthd` Crash
- Add `gracePeriodStateFromState:` swizzle alongside `ratchetStateFromState:` and `watchdogPackFromState:` on `LACDTORatchetSEPStateParser`.
- Add `dispatch_once` idempotency guard and strict arity (`3`) / ObjC return-arg type (`@` / `@`) validation before swizzling.
- Add host self-test (`LITER8_COREAUTH_TEST`) to `device/coreauthfix/build.sh`.

### 4.4 `device/boothelper/l8boot.c` & Build/Test Wiring
- In `device/boothelper/l8boot.c`: add opt-in restart of `coreauthd` when `/private/var/jb/.liter8-localauth` passes `trusted_marker()` (matching the exact pattern used for `ctkd`, `mobileactivationd`, `akd`, `accountsd`).
- Update `Tests/l8boot-tests.py` to test `.liter8-localauth` triggering `coreauthd` restart (and NOT restarting `coreauthd` when absent or untrusted!).
- Wire `localauthfix/build.sh` (`LITER8_LOCALAUTH_TEST`) and `coreauthfix/build.sh` (`LITER8_COREAUTH_TEST`) host tests into `Makefile`'s `integration` target.
- Update `device/README.md` with clear, accurate domestic passcode documentation (marker enable/disable, emergency SSH recovery, `--with-sep` compatibility, and known limits).

## 5. Verification Plan

1. **Host unit & self-tests:** `device/localauthfix/build.sh`, `device/coreauthfix/build.sh` (fat `arm64+arm64e`, ad-hoc signed, zero entitlements, all host self-tests pass).
2. **Repository test suites:** `make test`, `Tests/l8boot-tests.py`, `Tests/provision-guards-tests.py`, `Tests/fw-workflow-integration.sh`, `Tests/cli_assert.sh`, `Tests/python-workflow-tests.py`.
3. **Live iOS 18.7.12 (`22H390`) verification (non-destructive, reversible):**
   - Inspect live selector encodings in `SpringBoard` and `Preferences` first.
   - Stage updated `l8localauth.dylib` + `l8localauth.plist` to `/var/jb/usr/lib/TweakInject/` (backing up originals first) and test both dormant (marker absent) and active (marker present) behavior + emergency disable (`rm /private/var/jb/.liter8-localauth`), verifying zero crashes, SSH always reachable, and `--with-sep` iCloud/Keychain unaffected.
