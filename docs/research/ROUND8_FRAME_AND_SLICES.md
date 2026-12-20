# Round 8 frame and slices (hybrid iOS 27 on iPhone XS Max)

Living orchestration doc for Round 8. Each slice has its own `ROUND8_*.md` report; this file
holds the frame, the done predicate and the aggregate index. No device identifiers, Apple
binaries, tickets or personal data belong here.

## Done predicate

Round 8 is done when, at a clean head pushed to `origin/main`:

1. Every operator-reported bug is either fixed with a root-cause fix that reaches a fresh
   install, or documented as unfixable-here with the exact evidence that proves it (and no
   workaround claimed as a fix).
2. Every additional bug found by the hunt is triaged: fixed, or recorded with evidence and a
   discriminating test.
3. No previously working feature regressed (Round 1-7 fixes re-checked).
4. `swift build`, `make test` and the relevant Python suites pass at the final head.
5. `git status` is clean.

## Baseline at head `0d8cdcb`

- `swift build` exit 0, `make test` exit 0 (host baseline before any change).
- Device reachable read-only over SSH; device `/` is the RootHide jbroot overlay;
  `/tmp` is absent (`/var/tmp` exists); the default CrashReporter directory is empty.

## Slices

| # | Slice | Kind | Report | Result |
| --- | --- | --- | --- | --- |
| 1 | Photos black thumbnails after lock/unlock, wallpaper picker | research | `ROUND8_PHOTOS_THUMBNAILS.md` | running |
| 2 | Photos Hidden / Recently Deleted missing auth prompt | research + fix | `ROUND8_PHOTOS_AUTH.md` | PASS: fixed in `732df54` (host tests + `make test` pass; sheet rendering unverified on hardware) |
| 3 | iCleaner Pro instant crash | research | `ROUND8_ICLEANER.md` | PASS: setuid app with flags=0x0 ad-hoc signature is killed on first page touch; re-sign remedy unverified |
| 4 | Apple Music lossless stuck | research | `ROUND8_MUSIC_LOSSLESS.md` | ISSUES: no patch-safe root cause yet |
| 5 | Measure / ARKit | research | `ROUND8_MEASURE_ARKIT.md` | running |
| 6 | Discord crash on launch | research | `ROUND8_DISCORD.md` | PASS: abort inside ElleKit hook() called by Discord's libphoenix; not an OS bug |
| 7 | Daemon/log hunt | research | `ROUND8_DEVICE_HUNT_DAEMONS.md` | PASS: 5 new candidates |
| 8 | App/subsystem hunt | research | `ROUND8_DEVICE_HUNT_APPS.md` | running |
| 9 | Fresh-install map + regression audit | research | `ROUND8_FRESH_INSTALL_MAP.md` | PASS: 20 tweaks install; `device/acmucfix/` reaches no install path |

## Aggregate findings so far

- **l8cdp latent ordering defect** (`device/cdpfix/l8cdp.m:290-295`, same shape in
  `localauthfix`, `personafix`, `lsrebuildfix`, `filesfix`, `rebootui`): the
  `objc_addLoadImageFunc` callback is armed only when the constructor-time install was
  incomplete, and a *partially* successful install (one class hooked, one missing) never
  re-arms after the missing class appears later via lazy dlopen. Candidate fix: install both
  classes from the deferred queue and re-arm whenever either hook is still missing.
- Apple Music lossless: codec path exists in the shared cache; the failing evidence is key
  acquisition (`-11862` renew key, `-25308` SEP error, `AKS 0xE0000232`) with `absd` never
  started. Needs a live capture before any patch.
- Photos Hidden / Recently Deleted: root cause is a silent-success reply, not a missing hook.
  `coreauthd` has `l8localauth.dylib` loaded and the marker armed, and the domestic passcode
  store exists, but `-[ContextPluginACM evaluatePolicy:]` for policy 2 answers a check-only
  request (`1096 = 1`) with `@{}` and no UI mechanism, so `Photos` (which classifies as
  `Passcode`) is satisfied without anyone being asked. Hardware ACM is genuinely unavailable
  (`canEvaluatePolicy(1)` -> `-1000` / ACM `-3`, keybag slot 0 unloaded), which is separate.
  Owning file: `device/localauthfix/l8localauth.m` (`l8_daemon_evaluatePolicy`, ~392). The
  correct fix makes the interactive request reach `loadMechanism:kL8EventPasscode` and
  `_buildUiForMechanism:` so the passcode sheet verifies against the store; it is not a
  bypass. Note: the repo rebuilds this tweak from source in `fetch_payloads.sh`, so the
  locally stale ignored `device/payload-roothide/` copy is not a shipped defect.
- Discord: the abort is inside ElleKit `hook()` called from Discord's own `libphoenix.dylib`
  (11 identical SIGABRT stacks). Not an OS bug; the repo can only scope or deny injection.
- **PROVEN (orchestrator-checked): the boot tweak hooks lose the jbroot PATH.**
  `device/boothelper/l8boot.c:927` spawns `<jbroot>/usr/libexec/liter8/{roothide-fixlinks,tweaksign}`
  with `build_irisin_env()` (`l8boot.c:558`), which passes the inherited environment plus
  `DISABLE_TWEAKS=1` and never adds the jbroot bin directories. Evidence from the device's
  boot log: `roothide-fixlinks: line 10: dirname: command not found`, `tweaksign: line 63:
  dirname: command not found`, `liter8 tweaksign: ldid not found in
  /usr/bin:/bin:/usr/sbin:/sbin:...; nothing checked or re-signed`. Both tools do exist
  (`/usr/bin/ldid`, `<jbroot>/usr/bin/dirname`, `<jbroot>/usr/bin/ldid`), and a shell that has
  `<jbroot>/usr/bin` on PATH runs the same script fine. Consequence: after any dpkg/apt run the
  TweakInject dylibs are not re-signed to ad-hoc, and ElleKit silently discards them, so
  affected tweaks never load. Owning files: `device/tweaksign/tweaksign.sh`,
  `device/tweaksign/roothide-fixlinks.sh`, `device/boothelper/l8boot.c`; regression test
  `Tests/roothide-fixlinks-tests.py`.

## Rules for every slice

- Read-only device diagnostics only; no device-mutating step without explicit operator
  direction for the exact device, build, work directory, action and expected data loss.
- Root-cause fixes only: no speculative GPU/audio/auth hacks, no weakening of fail-closed
  guards, no runtime known-offset fallbacks.
- Each worker ends with `PASS` / `ISSUES` / `BLOCKED` plus evidence.
