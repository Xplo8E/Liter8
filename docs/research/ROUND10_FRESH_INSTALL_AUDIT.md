# Round 10: Fresh-Install Parity Audit (independent re-verification)

- **Date:** 2026-12-21
- **Repo:** Liter8, `main`, HEAD `630ba94`
- **Mode:** read-only. No repo file modified except this report. Device inspected read-only over `tools/sshdev` (no mutating command run).
- **Prior research:** `docs/research/ROUND9_FRESH_INSTALL_PARITY.md` (written at `289f2d7`), `docs/research/ROUND9_R8_FINDINGS.md`
- **Device (redacted):** `iPhone11,6` (`d331pap`, A12 `T8020`), kernel `Darwin 24.6.0 / xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, hybrid iOS 27 userland `24B156`. RootHide `.jbroot-E8CAE29F5E2392B0`. No serial, ECID, UDID or ticket recorded here.

## 0. Verdict

**ISSUES.** No gap from the Round 9 report is a P1 *fresh-install* blocker once its trigger conditions are applied. One P1 claim is **disproven on-device** (Gap 1). Two P2s remain real and reachable (Gap 3, Gap 5). Five P3s remain (Gap 6, Gap 7, Gap 8, Gap 9, and the `l8cfprefsd-hook` marker). Gap 2 is a P2 upgrade-path stall, not a fresh-install one. Gap 4 is a documented wontfix.

| # | Round 9 claim | Round 10 status | Severity now |
| --- | --- | --- | --- |
| 1 | `LocalAuthenticationUIService` filtered but never injected | **FIXED / claim disproven** (it is injected and loaded) | none |
| 2 | `l8wifi` fallback survives re-provision and aborts it | **Partly fixed** (retired at keychain step; `skip` not `die`; set-aside still omits it) | P2 |
| 3 | `.liter8-localauth` never armed by `finalize` | **Still open** (deliberate, documented; stale DB = permanent disarm) | P2 |
| 4 | `acmucfix` reaches no install path | **Wontfix by design** (`f6d948b`) | none |
| 5 | `h11` ANE donor files need manual `--board-assets` | **Still open** (no automatic caller) | P2 |
| 6 | `build.sh:23` stale plist assertion | **Fixed** | none |
| 7 | Marker set-aside list drift | **Still open** | P3 |
| 8 | No Preferences / LA-UI restart after arming | **Partly fixed** (LA UI restarted; Preferences not) | P3 |
| 9 | `roothide-fixlinks` "dir not found" silent no-op | **Still open** (daemon plist absent on device) | P3 |

## 1. Method

Read `AGENTS.md`, `ROUND9_FRESH_INSTALL_PARITY.md`, `ROUND9_R8_FINDINGS.md`, then re-read the fresh-install chain at HEAD:
`device/{sshrd_provision,sshrd_hybrid_transplant,finalize}.sh`, `device/boot/jbboot.sh`, `device/boothelper/l8boot.c`,
`device/launchdhook/lhook.c`, `device/localauthfix/*`, `device/acmucfix/*`, `device/roothide_fixlinks.py`,
`Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`, `scripts/hybrid_rootfs.py`, `scripts/hybrid_board_assets.py`, `tools/logdev`.
Commits between `289f2d7` and `630ba94` were diffed to see which gaps a later fix touched (`e650a09`, `dc34dcb`, `f6d948b`, `eae0c9b`, `100656d`, `66b5215`, `6efb220`).

## 2. Evidence classes

- **measured-device**: read on the live device this session.
- **source-static**: read from the repo at HEAD.
- **repo-test**: executed in this session.
- **prior-record**: quoted from an earlier research document, not re-measured.
- **unverified**: no discriminating test possible in this session.

## 3. Gap-by-gap findings

### Gap 1 — `LocalAuthenticationUIService` injection: FIXED (claim disproven)

The Round 9 report concluded the tweak was "filtered but never injected" because `lhook`'s deny lists do not name the host and because no restart line was seen. That reasoning was wrong: `lhook` injects by default and deny lists only *exclude*, so not being listed means it *is* injected.

Measured evidence (source-static + measured-device):

- `lhook.c:832-834` (`denied_at`): `kHardDeny`, `kSetuidDeny`, `kDefaultDeny` contain no `LocalAuthenticationUIService`, so it is not denied.
- The crash reports `LocalAuthenticationUIService-2026-12-21-092918.ips` / `-093155.ips` / `-092055.ips` list
  `"path": "/private/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0/usr/lib/TweakInject/l8localauth.dylib"` among the loaded images, and `-092055.ips` has `l8_unmanaged_initWithDataError` on the faulting thread with `-[PasscodeViewController passcodeViewPasscodeEntered:]` below it. The tweak therefore loads and runs in that host.
- `device/localauthfix/l8_hooking.h:83` (`is_localauth_ui_host`) is reachable in that process.
- `device/finalize.sh:3293-3294` now restarts the host after arming (`killall -9 LocalAuthenticationUIService`).

Residual (P2, different root cause): the LA-UI process **segfaulted** in `l8_unmanaged_initWithDataError` (`EXC_BAD_ACCESS`, KERN_INVALID_ADDRESS, "possible pointer authentication failure") on 2026-12-21 09:20-09:31. The failures were fixed by `dc34dcb` (16:20) and `e650a09` (16:44); the installed dylib is 21:12, so the live binary postdates the fix. Whether the crash is gone is **unverified**: it needs a passcode sheet opened in the LA-UI host after the 21:12 install. The host test matrix has no case that asserts the SEL reached `initWithPassword:` (`grep -n "initWithData\|SEL" device/localauthfix/test_l8_acm.m` is empty).

### Gap 2 — `l8wifi` fallback on re-provision: PARTLY FIXED (P2)

Source-static at HEAD:

- `device/sshrd_provision.sh:1336-1342`: the keychain step now queries for `l8wifi.dylib`, `.liter8-wifi-credentials`, or `wifid.orig` and calls `retire_wifi_library` when any exists. So the leftover fallback is removed at the keychain step.
- `device/sshrd_provision.sh:1152-1156`: when `wifi` runs before `keychain` (the default `STEPS` order, line 35) and `.liter8-keychain` is already present, the wifi step prints `skip "refusing to install l8wifi while ..."`. `skip()` is a print (`:129`), **not** a `die`, so the run continues.
- `device/sshrd_provision.sh:1938-1948` (`set_aside_tweak_markers`): still does not set aside `l8wifi.dylib` or `.liter8-wifi-credentials`. Those live on `/mnt1/usr/lib`, not in the jbroot, so they would need a separate retirement, which the keychain step now does.

Remaining risk: the Round 9 report's "hard stop" claim ("dies at 1152-1166") no longer matches the source; it is a `skip`. The `verify` step at `2984-3029` treats the retired state as expected. A re-provision is therefore no longer aborted, but the set-aside list is still incomplete for the Wi-Fi marker (Gap 7).

### Gap 3 — `.liter8-localauth` arming: STILL OPEN (P2, deliberate)

Source-static + measured-device:

- `device/sshrd_hybrid_transplant.sh:1613,1617`: arms the marker only when `l8localauth.dylib` is installed **and** `com.liter8.passcode.db` is absent.
- `device/finalize.sh:3280-3286`: a comment states finalize "only consumes the marker; it never arms one", with the rationale that an existing DB may mean the user deliberately disarmed the stack.
- Measured device: `.liter8-localauth` is `-rw-r--r-- root:wheel` (Dec 19 19:37) and `.liter8-localauth.pre-provision` exists (Dec 18 04:40); `com.liter8.passcode.db` is `-rw------- mobile:mobile` (Dec 20 09:39).

So a fresh install with no DB arms correctly, but a re-provision + finalize with a stale DB leaves the stack dormant until a human deletes the marker and DB. This is a design decision, not an oversight. A fix must add a `--rearm-passcode` style opt-in rather than silently overriding the user's choice.

### Gap 4 — `device/acmucfix/`: WONTFIX (documented)

`f6d948b` records it as research-only. `device/README.md:193` and `docs/ROOTHIDE_MODE.md:125` both say it is not shipped or deployed. `grep` over `device/*.sh`, `scripts/`, and `Sources/` finds no `acmuc` reference outside `device/acmucfix/` itself. `l8acmuc.dylib` is absent on the device. Older references in `docs/superpowers/plans|specs/` describe the original design, where it was later rejected (`docs/superpowers/specs/2026-12-17-domestic-passcode-design.md:23`). No stale reference claiming it ships remains in the operational docs.

### Gap 5 — `h11` ANE donor assets: STILL OPEN (P2)

Source-static + measured-device:

- `scripts/hybrid_board_assets.py:38-100`: `ane_arch: str = "h11"`; the plan includes `SceneIntelligence.framework/h11` and `ImagingNetworks/*.H11.*`.
- `--board-assets` is declared only as an optional CLI argument at `scripts/hybrid_rootfs.py:3449-3454` (`overlay`) and `:3550-3555` (`prepare-bundle`). `grep` over `Sources/`, `scripts/device_hybrid_provision.py`, `scripts/device_provision.py` and `Makefile` finds no caller passing it; the runbook `docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md:206,224` passes `D331p` by hand.
- Measured device: `/rootfs/System/Library/ImagingNetworks` holds 37 `*H11*` entries and `SceneIntelligence.framework/h11` holds 19 entries, so the assets are present on this install. That is consistent with the flag having been used, and it does not prove a fresh install without it would have them.
- The round-4 record (`docs/research/2026-12-19-hybrid27-round4-media-camera-audio.md:11`) recorded "no `boardAssets`" on the live bundle at that time (prior-record).

### Gap 6 — `build.sh:23` plist assertion: FIXED

`device/localauthfix/build.sh:23` now loops over `SpringBoard Preferences coreauthd LocalAuthenticationUIService`, matching all four entries in `l8localauth.plist:17-22`. A future added or removed target is caught.

### Gap 7 — `set_aside_tweak_markers` drift: STILL OPEN (P3)

`device/sshrd_provision.sh:1940` sets aside 8 markers (`.liter8-localauth`, `-persona`, `-files`, `-lsrebuild`, `-icloud`, `-sep-ctkd`, `-real-activate`, `-hybrid27`). It omits:

- `.liter8-wifi-credentials` (Gap 2; now retired at the keychain step instead),
- `.liter8-roothide-hooks` (armed by finalize, `device/finalize.sh:1679`; measured present on the device),
- `.liter8-cfprefsd-hook` (armed by finalize, `device/finalize.sh:1796`; measured absent on the device),
- `.liter8-fdr-sik-bypass`, `.liter8-remotepairing-fallback`, `.liter8-keychain` (all on `/mnt1/usr/lib`, not the jbroot).

Behavior is inconsistent per marker, not wrong by design.

### Gap 8 — Preferences / LA-UI restart: PARTLY FIXED (P3)

- `device/finalize.sh:3293-3294`: `LocalAuthenticationUIService` is restarted after arming (fixed).
- `device/boothelper/l8boot.c:822-840` (`restart_opted_in_daemons`) restarts `coreauthd` for the localauth marker but not `LocalAuthenticationUIService`.
- `Preferences` is restarted only under `--with-sep` (`device/finalize.sh:3300`). A passcode sheet opened from an already-running Preferences can still run pre-fix code, but Preferences is relaunched on demand for Settings, so impact is low.

### Gap 9 — `roothide-fixlinks` silent scope gap: STILL OPEN (P3)

- `device/finalize.sh:1281-1299,1384-1401`: finalize installs `com.liter8.roothide-fixlinks.plist` into `$JBROOT/Library/LaunchDaemons`, with an install-and-verify path and a `CHECK_ONLY` path that marks `FINALIZE_INCOMPLETE=1` if missing.
- Measured device: the plist is absent at `.../Library/LaunchDaemons/` (only 5 third-party plists there), yet `$JBROOT/etc/dpkg/dpkg.cfg.d/liter8-roothide-fixlinks` and `$JBROOT/usr/libexec/liter8/roothide-fixlinks` are installed. So `l8boot: ran roothide-fixlinks` in `jbboot.log` covers only the dpkg hook.
- `device/roothide_fixlinks.py:196-200` (`_is_runtime_dangling_scope`) plus `:283-291`: only a dangling link under `RUNTIME_DANGLING_ROOTS` is reported, and only in `check_only` mode; the fix mode silently skips it. A dangling `LaunchDaemons/.../ProgramArguments` path is not under those roots, so it is never reported.

## 4. Additional audits requested

### 4.1 `l8usermanager.dylib` deployment: MODE 1 AND MODE 2 BOTH PRESENT (P3, redundancy)

- Mode 1 (System shim): `device/sshrd_provision.sh:1490-1492` deploys `/usr/lib/l8usermanager.dylib` and weak-loads it into `/usr/libexec/usermanagerd`. Measured device: `/usr/lib/l8usermanager.dylib` (204192 bytes, Dec 21 21:19) and `usermanagerd` contains one `l8usermanager.dylib` string while `usermanagerd.orig` contains none.
- Mode 2 (TweakInject): `<jbroot>/usr/lib/TweakInject/l8usermanager.{dylib,plist}` exists on the device (`-rwxr-xr-x root wheel`, Dec 18 12:47) with a `usermanagerd` executable filter. **No repo source stages this** (`grep -rn "TweakInject/l8usermanager"` over `.sh/.py/.swift` is empty; `TWEAK_SET` does not include it). It is a stale manual install, and it duplicates the same interposers through a second path.
- Recommended: confirm the live `usermanagerd` loads the shim once (not twice), and remove the stale `TweakInject` pair so one delivery mode remains.

### 4.2 `l8cfprefshook.dylib` deployment: DEPLOYED, MARKER ABSENT (P3)

- Staged in `TWEAK_SET` (`device/sshrd_provision.sh:1788-1789`), built in `device/fetch_payloads.sh:1175-1183`, and consumed by `device/finalize.sh:1793-1819` / `:3262-3265`.
- Measured device: dylib+plist present in `TweakInject/`, `.liter8-cfprefsd-hook` absent. finalize leaves it unarmed only on A12 T8020 PPL, but this device reports `T8020`, so finalize would hit the `skip "A12 T8020 PPL lacks kernel-codesign-invalid"` branch (`device/finalize.sh:1799-1801`). The device's kernel name says T8020 (A12), so the skip is consistent with the device, and the hook is dormant by design there. The A13 claim is prior-record; it could not be exercised here.

### 4.3 `KernelHybridBatteryPackResolver` (2105 records): CONSISTENT

`Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift:609-611` asserts `records.count == 2105` for `KernelBootHybridSEPResolver`, with the comment "2223 after the 2 GPU-role records ... minus 118 from KernelHybridBatteryPackResolver dropping its Round 7 child-iterator mirror (244 -> 126 shim words)", re-verified against 22H390. `KernelPlanResolvers.swift:201` includes the BatteryPack resolver and `:206` the GPURole resolver. `66b5215` is the commit that dropped the mirror. This is the source-static + repo-test path (the exact-build fixture needs private inputs, which are absent here, so the assertion itself was not executed).

### 4.4 `KernelHybridGPURoleResolver`: WIRED, COMMENT-ONLY CHANGE

Declared at `Sources/Liter8Core/Resolvers/Kernel/KernelHybridGPURoleResolver.swift:83`, registered in `Sources/Liter8CLI/Support.swift:76,402-404` and in the `boot-hybrid-sep` plan (`KernelPlanResolvers.swift:206`), with tests at `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridGPURoleResolverTests.swift`. `f6d948b` changed only its comments (16 lines), stating that the widening removes runningboardd's `setpriority` EINVAL, and that IOGPUFamily reads neither `[proc+0x3f0]` nor `[proc+0x3f1]`, so a `BackgroundExecutionNotPermitted` abort is not cleared by it.

### 4.5 `tools/logdev`: FIXED

`tools/logdev:14-60` now probes `/private/var/root/oslog`, then `/var/root/oslog`, then an active `.jbroot-*/var/mobile/oslog`, and prints which path it used (`eae0c9b`). This addresses `ROUND9_R8_FINDINGS.md` item 3.

### 4.6 `roothide-fixlinks` / `tweaksign` PATH handling in `l8boot`/`finalize`: OK

`device/boothelper/l8boot.c:894-938` (`run_trusted_hook_script`) checks the script is a root-owned, non-symlink regular file whose parent dir is root-owned and not group/other-writable, then `posix_spawn`s it by absolute path with the inherited environment (plus `DISABLE_TWEAKS=1`). It does not depend on `PATH`. Measured device: both scripts are `-rwxr-xr-x root:wheel` in `/usr/libexec/liter8/`, and `jbboot.log` shows `l8boot: ran roothide-fixlinks` and `l8boot: ran tweaksign`. No PATH defect found.

## 5. Phase 3 patch plan (disjoint file sets)

Each row is one worker; rows touch disjoint files.

| Worker | Files | Change | Priority |
| --- | --- | --- | --- |
| W1 | `device/localauthfix/test_l8_acm.m` (only), `device/localauthfix/build.sh` (test wiring only) | Add a host test that a stub `initWithPassword:` records the SEL it receives and asserts it is `initWithPassword:`, plus a seal-failure case that returns the original path. Guards the LA-UI segfault. | P1 |
| W2 | `device/sshrd_provision.sh` (only) | Add `.liter8-roothide-hooks`, `.liter8-cfprefsd-hook`, `.liter8-wifi-credentials` to `set_aside_tweak_markers` (line 1940), with the Wi-Fi marker retirement kept at the keychain step. | P3 |
| W3 | `device/finalize.sh` (only) | Restart `Preferences` and `LocalAuthenticationUIService` in the localauth block; add a `--rearm-passcode` opt-in that arms `.liter8-localauth` only when the user asks; convert a missing `com.liter8.roothide-fixlinks.plist` into a `skip` with an explicit reason. | P2/P3 |
| W4 | `device/roothide_fixlinks.py` (only), `Tests/roothide-fixlinks-tests.py` (only) | Report a dangling link outside `RUNTIME_DANGLING_ROOTS` when it is a `LaunchDaemons` `ProgramArguments` target, and add a test for it. | P3 |
| W5 | `scripts/hybrid_rootfs.py` (only) | Make `--board-assets` default from the target device's board (or fail loudly when the bundle came from a `prepare-bundle` run without it), so a fresh install cannot silently lose `h11`. Update the runbook line to say the flag is now automatic. | P2 |
| W6 | `device/sshrd_provision.sh` (only) | Remove the stale `TweakInject/l8usermanager.*` pair in `set_aside`/deploy so only the System-weak-load mode remains. (Overlaps W2's file; run W2 and W6 in the same worktree or merge them.) | P3 |

W2 and W6 both touch `device/sshrd_provision.sh`; merge them into one worker to keep file sets disjoint. W3 is the only worker on `device/finalize.sh`.

## 6. Drift table: live device vs a fresh install

| Item | Live device | Fresh install |
| --- | --- | --- |
| `LocalAuthenticationUIService` tweak | loaded (crash evidence), restarted by finalize | loaded; plist filter + finalize restart (OK) |
| `.liter8-localauth` | armed (predates set-aside) | armed only by transplant when no DB exists (Gap 3) |
| `.liter8-wifi-credentials` / `l8wifi.dylib` | absent (retired) | absent on a clean run; retired at keychain step on re-provision (Gap 2) |
| `l8acmuc.dylib` | absent | absent (wontfix) |
| `ImagingNetworks/*H11*` | 37 entries | only with manual `--board-assets D331p` (Gap 5) |
| `SceneIntelligence.framework/h11` | 19 entries | same as above |
| `.liter8-roothide-hooks` | armed | armed by finalize (OK) |
| `.liter8-cfprefsd-hook` | absent | skipped on T8020 (by design) |
| `com.liter8.roothide-fixlinks.plist` | absent | installed by finalize (drift, Gap 9) |
| `TweakInject/l8usermanager.*` | present (stale) | not staged by any source (§4.1) |

## 7. What could not be verified

- Whether the LA-UI segfault is gone after the 21:12 dylib install; that needs a passcode sheet in the LA-UI host.
- The `2105` record assertion itself; it needs private exact-build fixtures (`LITER8_FIXTURE_ROOT`).
- The A13 `cfprefsd` arm path; this device is A12 `T8020`.
- Whether a fresh `prepare-bundle` without `--board-assets` really omits `h11`; that needs a mounted donor/target pair.
- Any device-mutating step: no restore, boot, provision, finalize, hybrid-provision, daemon restart or code modification was run.

## 8. Evidence index

- **Device reads (read-only):** `ps aux`; `<jbroot>/.liter8-*` markers; `TweakInject/` listing; `/usr/lib/l8*.dylib`; `usermanagerd` vs `.orig` string counts; `.../Library/LaunchDaemons/`; `etc/dpkg/dpkg.cfg.d/`; `jbboot.log`; `LocalAuthenticationUIService-*.ips`; `ImagingNetworks`/`SceneIntelligence.framework/h11` counts.
- **Host:** `git show`/`git log -S` for `f6d948b`, `6d7e9a3`, `dc34dcb`, `e650a09`, `66b5215`, `eae0c9b`.
- **Not run:** any test suite requiring private fixtures or `make setup`, and any device-mutating command.

## 9. Status summary

| Gap | Status |
| --- | --- |
| 1 LA-UI injection | fixed |
| 2 l8wifi re-provision | partly fixed (P2) |
| 3 localauth arming | still open (P2, deliberate) |
| 4 acmucfix | wontfix |
| 5 h11 board assets | still open (P2) |
| 6 build.sh assertion | fixed |
| 7 marker set-aside | still open (P3) |
| 8 Preferences/LA-UI restart | partly fixed (P3) |
| 9 fixlinks silent no-op | still open (P3) |

ISSUES
