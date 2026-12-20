# Round 8: Photos Hidden / Recently Deleted does nothing, no passcode prompt

Date: 2026-12-20
Target: `iPhone11,6` (`d331pap`, A12 `T8020`), iOS 27 userland on `18.7.12` (`22H390`) base, RootHide `.jbroot-<16HEX>`, read-only root SSH (`tools/sshdev`).
Scope: read-only live investigation. No device writes, no daemon restarts, no code changes.

---

## 1. Summary

Three separate layers decide this. Only the first is broken.

1. **`coreauthd` answers `canEvaluatePolicy:2` with success.** Measured live: `canEvaluatePolicy(2)=1` and `evaluatePolicy(2)` returns success with no prompt. So `Photos` does not see "no passcode" and does **not** take the early-return path.
2. **`Photos` classifies auth as "Passcode"** (`[SystemAuthenticationObserver] Calculated authentication type as Passcode`), which is correct.
3. **The passcode that `coreauthd` accepts is the domestic software passcode.** Hardware `ACMContextVerifyPolicyEx` still fails (`ACM verification ... failed: -3`), but `l8localauth.dylib` short-circuits it. The response is near-instant (0.6-6 ms) and never builds a UI mechanism.

The no-prompt symptom follows from (3): the domestic path answers "authenticated" without any user interaction, so a prompt is never requested. It also means the Hidden / Recently Deleted gate is currently **not** an authentication gate at all for anyone who can reach it. Face ID and hardware passcode remain unusable because keybag slot 0 is unloaded (`ACM -3`).

---

## 2. Live evidence

| Check | Observation | Command |
| --- | --- | --- |
| `coreauthd` | running, `pid 47819`, `user/501/com.apple.CoreAuthentication.daemon`, `last exit reason = JETSAM_REASON_MEMORY_IDLE_EXIT` (idle exit, not a crash) | `launchctl print user/501/com.apple.CoreAuthentication.daemon` |
| `keybagd` | running, `pid 30421` | `launchctl print system/com.apple.mobile.keybagd` |
| injected images in `coreauthd` | `l8hybrid27.dylib`, `l8coreauth.dylib`, `l8localauth.dylib`, `ModuleACM`, `MechanismBase`, `ModuleBase` | `footprint -v -p 47819` |
| `l8coreauth` activity | mapped, but no `l8coreauth: padded short SEP ratchet state` or ratchet lines in captured `coreauthd` logs, so it never had to pad anything in this session | `oslog -p 47819` |
| injected images in `Photos` | `l8hybrid27.dylib` only (no `l8localauth`) | `footprint -v -p 61734` |
| injected images in `SpringBoard` | `l8hybrid27.dylib`, `l8roothidehooks.dylib`, `l8localauth.dylib` | `footprint -v -p 373` |
| injected images in `Preferences` | `l8hybrid27.dylib` only | `footprint -v -p 17980` |
| `.liter8-localauth` | present, `root:wheel 0644`, 0 bytes | `/bin/ls -la $JB/.liter8-*` |
| domestic passcode DB | present, `mobile:mobile 0600`, 96 bytes; header `L8PC`, version `1`, type `0` (simple-6), pin length `6`, iterations `100000`, attempts/lockout zero | `od -A d -t x1 -N 32` |
| `l8localauth.dylib` on device | `429440` bytes, `sha256 f66ea736...70717a7`, matches repo `device/localauthfix/l8localauth.dylib`; the staged copy in `device/payload-roothide/` is stale (`4a4af884...`) | `sha256sum` over SSH |
| keybag files | `/private/var/keybags/{liter8_slot0.kb,liter8_system.kb,persona.kb,usersession.kb}` exist; `liter8_slot0.kb` is `0644` | `/bin/ls -la /private/var/keybags/` |
| Photos auth state | `[SystemAuthenticationObserver] Calculated authentication type as Passcode`; `canEvaluatePolicy:1` still fails `-1000 / -3`; `canEvaluatePolicy:2` returns `{}` | `oslog` during a Photos relaunch |

### Probes (compiled on host, run from `<jbroot>/tmp`, deleted after; one earlier attempt staged under `/var/tmp`, also removed)

`LAContext` probe:

```text
canEvaluatePolicy(1)=0  err=... Code=-1000 "ACM verification of DeviceOwnerAuthenticationWithBiometrics on ACMContext 0 failed: -3"
canEvaluatePolicy(2)=1  err=none          (0.6-2.2 ms, repeated calls)
evaluatePolicy(2) reply=1 err=none        (2.8-6.4 ms, no prompt)
evaluatePolicy(2, interactionNotAllowed) reply=1 err=none
biometryType=2
evaluatedPolicyDomainState=nil
```

MobileKeyBag probe:

```text
MKBGetDeviceLockState(nil)=3             (no passcode / unformatted protection)
MKBDeviceUnlockedSinceBoot=1
MKBDeviceFormattedForContentProtection=0  (no hardware passcode is set)
```

`coreauthd` `oslog` while the probe ran:

```text
evaluatePolicy:2 options:{ 1000 = 1; 1096 = 1; }, uiDelegate:0 ... rid:52
evaluatePolicy rid:52 returned { }
evaluatePolicy:2 options:{ 1096 = 1; 2 = "probe interactive"; }, uiDelegate:0 ... rid:53
evaluatePolicy rid:53 returned { }
```

No `ACMContextVerifyPolicyEx` line appears for policy 2. It appears only for policy 1:

```text
ACMLib: ACMContextVerifyPolicyEx: called.
ACMLib: performCommand: cmd(3) on CS[0] -> ok.
Error ... Code=-1000 "ACM verification of DeviceOwnerAuthenticationWithBiometrics on ACMContext 0 failed: -3"
```

`Photos` `oslog` on relaunch:

```text
[SystemAuthenticationObserver] Calculating authentication type
[SystemAuthenticationObserver] Biometrics not available for auth. Error: ... Code=-1000 ...
[SystemAuthenticationObserver] Calculated authentication type as Passcode, took 0.1s
```

---

## 3. Ranked causes

| Rank | Cause | Status | Discriminating evidence |
| --- | --- | --- | --- |
| 1 | `l8localauth`'s `ContextPluginACM evaluatePolicy:` hook answers policy 2 check-only requests (`1096 = 1`) with success and never builds a UI mechanism | **Supported** | policy 2 returns in ms with no prompt and no `ACMContextVerifyPolicyEx` line; policy 1 still reaches ACM and fails `-3` |
| 2 | Hook missing or not loaded | **Ruled out** | `l8localauth.dylib` mapped into `coreauthd`; policy 2 no longer reaches ACM whereas Round 7 recorded `-1000 / -3` |
| 3 | Hardware passcode/SEP path genuinely broken | **Confirmed but not the cause of "no prompt"** | `MKBGetDeviceLockState=3`, `MKBDeviceFormattedForContentProtection=0`, ACM `-3`; this is why Face ID and a real passcode cannot work, and why a domestic substitute exists |

Follow-up after the measurement: a later relaunch of `Photos` produced `evaluatePolicy:1` -> `-1000/-3`, `evaluatePolicy:2` -> `{}`, `evaluatePolicy:3` -> `-1000/-3` in `coreauthd` (`pid 47819`). Policy 2 still succeeds without an ACM call or a prompt.

Leak detail: the options for rid:53 show `1096 = 1` and no `1000`, so `checkOnly` was true and the hook's second branch (`checkOnly && (notInteractive || uiDelegate == nil)`) replied `@{}` immediately. For rid:52 (`1000 = 1; 1096 = 1`) the same branch applies. `ContextPluginACM` currently rejects one of those requests before the mechanism stage, which matches `Skipping processing of request rid:5x by <private>` and no `loadMechanism` / `_buildUiForMechanism` in the log.

---

## 4. Discriminating tests (read-only unless noted)

1. **Hook loaded?** `footprint -v -p <coreauthd pid> | grep l8localauth` (currently: yes).
2. **Hook answering?** Run an `LAContext canEvaluatePolicy:2` probe and watch `coreauthd` `oslog` for `ACMContextVerifyPolicyEx` on policy 2 (currently: absent, so the hook answers).
3. **Interactive path reachable?** Set a `uiDelegate` on the probe's `LAContext` (`-setUiDelegate:` exists; the delegate protocol is `LAUIDelegate` with one required method, `event:params:reply:`), then look for `_buildUiForMechanism` / `LocalAuthenticationUIService` in the `coreauthd` log. Not yet run: it opens a visible sheet on the device. (A plain `evaluatePolicy:2` from a probe logs no `uiDelegate`, so it only exercises the check-only branch.)
4. **Marker off?** With the operator's approval, remove `.liter8-localauth` over SSH and re-probe: policy 2 should return to `-1000 / -3`. That is a device write and was not done.

---

## 5. Proper fix (repo, not a bypass)

Owning layer: `device/localauthfix/l8localauth.m` (`l8_daemon_evaluatePolicy`, ~line 392).

1. **Check-only requests must not skip the mechanism that owns verification.** `checkOnly && (notInteractive || uiDelegate == nil)` currently replies `@{}` once armed. Two things follow: `canEvaluatePolicy:2` reports a usable passcode even when hardware auth is dead (fine for a domestic passcode), but a caller that treats check-only success as proof of authentication is silently satisfied. Keep the preflight success only for `1096` requests (as the comment at `l8localauth.m:407-410` intends) and make sure an interactive request without `1096` never reaches the same branch. Unit tests at `l8localauth.m:3789-3815` already assert that `1000`-only requests return `-1004`; the live rid:52/53 traffic shows `1096` present, so the hook is behaving as written and the gap is that policy 2 never builds a UI.
2. **Never answer an interactive request without a mechanism.** For `policy == 2` with `uiDelegate != nil` and no check-only flag, the current code should reach `loadMechanism:kL8EventPasscode` + `_buildUiForMechanism:` (already written) or return `kL8ErrorInternal`. If `ContextPluginACM` rejects the request earlier, that is the next thing to wire: the request must reach `MechanismManagerACM` so `MechanismPasscode` (whose `isPasscodeSetForUser:` and `verifyPasscode:` are hooked) presents `LocalAuthenticationUIService` and verifies against `com.liter8.passcode.db`.
3. **Keep Face ID failing closed.** `canEvaluatePolicy(1)` should keep returning `-7` (`LAErrorBiometryNotEnrolled`) rather than `-1000`, so clients pick passcode rather than showing a Face ID error.

This keeps the software-passcode design (PBKDF2 store, constant-time verify, backoff) and removes the silent-success behaviour. It does not weaken any check: it makes the check happen.

---

## 6. Repo files that would change

- `device/localauthfix/l8localauth.m` (evaluate-policy preflight/interactive branch)
- `device/localauthfix/l8_acmdaemon.m` (only if the ACM credential read-back is on the interactive path)
- `Tests/python-workflow-tests.py` / `device/localauthfix` host tests (`LITER8_LOCALAUTH_TEST`) for the check-only and interactive cases
- `docs/research/ROUND8_PHOTOS_AUTH.md` (this file)

`l8localauth.plist` needs no change: `Photos` must not be injected, and fixing `coreauthd` covers every `LAContext` client. `Preferences` is listed in the plist but had no `l8localauth.dylib` mapped at check time (it had just restarted), so the plist and the live mapping disagree on that target.

---

## 7. Corrections to earlier rounds

- Round 7 (§1) reported `canEvaluatePolicy:2` failing with `Code=-1000 / ACM -3` and `Photos` settling on `authenticationType = 1`. It now succeeds, `Photos` classifies as `Passcode`, and `l8localauth.dylib` is deployed and loaded (Round 7 saw a crash-looping `coreauthd` and a different dylib).

## 8. Not verified

- What `Photos` does after `authenticationType = Passcode` when Hidden is tapped from the UI: `oslog` only shows `PrivacyController [...] Smart album just changed privacy sensitivity to YES`, so the tap path itself was not reproduced (needs a real UI tap or an interactive `evaluatePolicy` probe with a `uiDelegate`).
- Whether `LocalAuthenticationUIService` can present a passcode sheet at all on this hybrid.
