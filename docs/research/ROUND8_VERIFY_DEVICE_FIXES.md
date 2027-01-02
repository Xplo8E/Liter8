# Round 8: adversarial verification of three device-side fixes

Date: 2026-12-20
Repo: Liter8, branch `main`, head `4784284`. Read-only review: no repo change.
Scope: `732df54` (localauth silent success), `3f6cd61` (boot-hook PATH),
`77dbd64` + `d18631c` (TweakInject image-callback re-arm).
Device: not touched (all checks are host-side or source-level).

Verdict summary:

| Fix | Verdict |
| --- | --- |
| `732df54` localauth silent success | CONFIRMED |
| `3f6cd61` boot-hook PATH | CONFIRMED |
| `77dbd64` + `d18631c` re-arm | REFUTED (one hard defect, one bounded-growth defect) |

---

## 1. `732df54` - localauth silent success: CONFIRMED

Checked against `device/localauthfix/l8localauth.m` (`l8_daemon_evaluatePolicy`,
line 420) and `l8_hooking.h`.

- **No remaining silent-success path.** The only `@{}` reply in the whole file
  is line 458, now reached only when `checkOnly && notInteractive`
  (`1096=1` and `1000=1`). Every other policy-2 request either builds the
  passcode mechanism (`loadMechanism:` + `_buildUiForMechanism:` +
  `authenticateForRequest:`) or returns `-1004` / `-1000` / the mechanism error.
- **Preflight shape is exactly `canEvaluatePolicy:`.** `1000=1` plus `1096=1`
  and no UI delegate is what `-[LAContext canEvaluatePolicy:error:]` sends; an
  interactive `evaluatePolicy:` carries `1096=1` and `2="reason"` without
  `1000` (live rid:53 in `ROUND8_PHOTOS_AUTH.md`). That request no longer takes
  the preflight branch.
- **Policy 2 with a UI delegate reaches the mechanism or a real error.** The
  `notInteractive || uiDelegate == nil` guard is the only early return left, and
  both arms return `-1004`, never success.
- **Policy 1 -> `-7` affects no other caller in the repo.** The only other
  `-1000` consumer is `device/pairingfix/l8pair_auth.m:48`, which matches a
  `-1000` for private policy 1028 in lockdownd, not policy 1. `-7`
  (`LAErrorBiometryNotEnrolled`) is the documented Apple-expected answer for a
  device without enrolled biometrics, so LA clients take their not-enrolled
  path instead of an ACM error. `ROUND8_PHOTOS_AUTH.md` §5 item 3 asks for
  exactly this.
- **Backoff, constant-time verify and the PBKDF2 store are untouched.**
  `l8_passcode_store.c` and `l8_acm*.m` have no hunk in this commit.
- **Host test:** `cd device/localauthfix && ./build.sh --host-test-only`
  -> exit 0 (`PASS: all l8localauth host tests passed`, plus both
  `l8_acm rootless/roothide host tests passed`).
- **The new tests fail on the pre-fix logic** (scratch copy under
  `/var/tmp/l8rearm`, production condition reverted to
  `checkOnly && (notInteractive || uiDelegate == nil)`, tests unchanged):
  exit 1 with `FAIL: active: policy 2 @1096=YES interactive with nil uiDelegate
  returns -1004`, `FAIL: active: policy 2 @1096=YES only (nil uiDelegate)
  returns -1004, not @{}`, plus the two re-arm failures from the same commit.

Unverified (hardware): whether the passcode sheet actually renders and whether
Photos Hidden now prompts. The code no longer answers without verification, but
no device run proves the sheet appears.

---

## 2. `3f6cd61` - boot-hook PATH: CONFIRMED

Checked `device/tweaksign/tweaksign.sh`, `device/tweaksign/roothide-fixlinks.sh`
and every caller.

- **`SELF_DIR=${0%/*}` covers every invocation form in the repo.**
  - `l8boot.c:931` (`run_trusted_hook_script`) spawns
    `posix_spawn(path, argv={"<jbroot>/usr/libexec/liter8/tweaksign"})`: absolute
    path, `SELF_DIR` is the install dir. This is the case the fix exists for.
  - dpkg post-invoke (`liter8-tweaksign.cfg`, `liter8-roothide-fixlinks.cfg`)
    passes the absolute script path.
  - `device/setup_debugger.sh` and `device/finalize.sh` invoke
    `'${JBROOT}/usr/libexec/liter8/<hook>'` - absolute.
  - `finalize.sh:2382` pipes the script into `/var/jb/bin/sh -s -- --list`.
    `$0` is then `sh`, so `SELF_DIR=.` and the `case "${0##*/}"` that derives
    `JBROOT` from the script dir does not match: `JBROOT` stays `/var/jb`, which
    is the correct rootless root for that call. `--list` only reads
    `$JBROOT/usr/lib/TweakInject`, so the behaviour is unchanged from before.
  - No caller invokes it by bare name from a PATH entry.
- **jbroot dirs last is safe.** `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` come
  first, so `ldid`, `dirname`, `readlink`, `find`, `od` resolve to the system
  copies when present; the jbroot copies are the fallback. The bootstrap tools
  are iOS binaries and running them off-device or from a foreign environment is
  exactly what the comment warns about.
- **Fail-closed in `roothide-fixlinks` is preserved and strengthened.** The
  `must be invoked from <jbroot>/usr/libexec/liter8` check, the jbroot name
  checksum, `is_real_jbroot_dir`, and a new required-tool loop
  (`readlink find ln od rm tr`, exit 1 when missing).
- **Exit contract unchanged.** `tweaksign` still exits 0 as the dpkg hook, 2 for
  `--list` when ldid is missing, and the message is now an explicit
  `WARNING ... NOTHING was checked or re-signed`.
- **Tests:** `python3 Tests/roothide-fixlinks-tests.py` -> exit 0, 13 tests OK.
  The two tests added by this commit fail against the pre-fix scripts
  (`FAIL: test_hooks_find_their_own_tools_with_a_minimal_path`,
  `FAIL: test_tweaksign_missing_ldid_is_loud_and_keeps_exit_contract`), so they
  test behavior, not source text.
- `l8boot.c` itself still passes the inherited environment unchanged
  (`build_irisin_env`); the fix is entirely in the scripts, which is the right
  layer since the dpkg hooks get the same bare PATH.

---

## 3. `77dbd64` + `d18631c` - re-arm: REFUTED

### 3a. Hard defect: the filesfix device build does not compile

`device/filesfix/build.sh` (no `--host-test-only`) -> exit 1:

```
l8files.m:1462:60: error: use of undeclared identifier 'l8files_image_loaded'
 1462 |     if (!atomic_load(&gAllResolved)) objc_addLoadImageFunc(l8files_image_loaded);
```

`l8files_rearm_if_incomplete()` is at line 1457, but its forward declaration
of `l8files_image_loaded` is at line 1907, inside `#ifndef LITER8_FILES_TEST`.
`--host-test-only` compiles only the `#ifdef LITER8_FILES_TEST` branch, so it
passes while the shipped dylib cannot be built. `d18631c` fixed the same
forward-declaration problem for `l8lsrebuild.m` and `l8rebootui.m` but not
`l8files.m`.

Required change: declare `static void l8files_image_loaded(const struct
mach_header *header);` above `l8files_rearm_if_incomplete()` (line ~1455), or
move the helper below the existing declaration.

Consequence: `fw provision`'s tweak stage (`fetch_payloads.sh:1131`,
`( cd filesfix && ./build.sh )`) fails on a fresh payload build, and
`l8files.dylib` is not produced.

The other five device builds pass: `cdpfix`, `localauthfix`, `personafix`,
`lsrebuildfix`, `rebootui` all exit 0.

### 3b. Bounded-growth defect: one registration per deferred install

`objc_addLoadImageFunc` replays every already-loaded matching image
synchronously on each registration (measured on this host in `/var/tmp/l8_replay*`:
216 of 394 images replayed per call, identical on the 2nd and 3rd registration).

In `device/cdpfix/l8cdp.m` (`l8cdp_rearm_if_incomplete`) and
`device/localauthfix/l8localauth.m` (`image_loaded` is re-registered from
`deferred_install`), the re-arm happens on every deferred install while the set
is incomplete. Each registration replays the target images, each replay
enqueues another deferred install, and each deferred install registers again.
The number of pending blocks grows by (target images - 1) per generation until
the hook set completes. This is bounded by completion, not by image count, and
it contradicts the commit message's "bounded by the number of images".

`l8rebootui.m`, `l8lsrebuild.m`, `l8personafix` and `l8files.m` re-arm only
from the install queue and their callbacks return early once armed, so they do
not amplify the same way; the cdp/localauth pair has no such return-early guard
before the registration.

Required change: guard the re-arm with a "callback already registered" flag
(clear it in the callback before dispatching), so at most one registration is
outstanding at a time.

### 3c. What is correct

- Flags are published only after the swaps succeed in all six files
  (`g_all_hooked`, `gLAFInstalled`, `gL8HooksInstalled`, `gInstalled`,
  `gHooked`, `gAllResolved`).
- Callback bodies stay pure C: Mach-O header parsing plus `dispatch_async_f`;
  arming happens on the install queue, never under libobjc's runtime lock.
- The host tests do fail on the pre-fix logic (scratch copies with the re-arm
  removed): `cdpfix` 2 failures, `filesfix` 1 failure, `personafix` exit 21,
  `lsrebuildfix` 1 failure, `rebootui` 1 failure, `localauthfix` 2 failures.
- Host tests at head: cdpfix PASS, filesfix PASS, personafix PASS, lsrebuildfix
  PASS, rebootui PASS, localauthfix PASS (all exit 0).

---

## 4. Fresh-install integration

- All six shims are built by `device/fetch_payloads.sh:1129-1137` and installed
  by `device/sshrd_provision.sh` (`TWEAK_SET`, lines 1768-1822). No silent gap
  in deployment.
- The filesfix build failure in 3a is a hard stop in that stage, so a fresh
  install cannot get a current `l8files.dylib` until it is fixed.
- Markers (`.liter8-localauth`, `.liter8-persona`, `.liter8-files`,
  `.liter8-lsrebuild`, `.liter8-hybrid27`) are set aside by
  `set_aside_tweak_markers` during `fw provision` and re-armed by `finalize.sh`
  (or hybrid-provision for localauth/hybrid27). A fresh install stopping after
  provision leaves these features dormant by design. The re-arm fix changes
  nothing here.
- Not verified: no device run in this review.

## 5. Docs and tests

- Research docs match the code for localauth and the boot hooks.
  `ROUND8_PHOTOS_AUTH.md` §5 asks for `-7` for policy 1 and the code now does it.
- `device/README.md` and the pinned `device/localauthfix/l8localauth.dylib`
  artifact predate both commits (artifact sha256 `f2153d4e...` at head vs
  `488bae7e...` rebuilt from `732df54^`), so the committed ignored binary is
  stale; `fetch_payloads.sh` rebuilds it from source, so this is not a shipped
  defect, but any device check that hashes the repo file is testing old code.
- No test asserts on source text: the localauth, cdp, files, persona, lsrebuild
  and rebootui host tests are compiled C/ObjC tests, and
  `Tests/roothide-fixlinks-tests.py` runs the real scripts.

---

## 6. Commands and exit codes

| Command | Exit |
| --- | --- |
| `device/localauthfix/build.sh --host-test-only` | 0 |
| `python3 Tests/roothide-fixlinks-tests.py` | 0 (13 tests OK) |
| `device/cdpfix/build.sh` | 0 |
| `device/filesfix/build.sh --host-test-only` | 0 |
| `device/filesfix/build.sh` | **1** (`use of undeclared identifier 'l8files_image_loaded'`) |
| `device/personafix/build.sh --host-test-only` | 0 |
| `device/lsrebuildfix/build.sh --host-test-only` | 0 |
| `device/rebootui/build.sh --host-test-only` | 0 |
| pre-fix localauth (scratch, condition reverted) | 1 (4 FAIL) |
| pre-fix roothide (scratch, old scripts + new tests) | 1 (2 FAIL) |
| pre-fix re-arm (scratch, re-arm removed) | 1 / 1 / 21 / 1 / 1 / 1 |

ISSUES: `device/filesfix/l8files.m:1462` does not compile in the device build
(missing forward declaration); `device/cdpfix/l8cdp.m` and
`device/localauthfix/l8localauth.m` can accumulate unbounded re-registrations
while a hook target is incomplete.
