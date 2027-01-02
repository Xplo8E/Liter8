# Round 9: Fresh-Install Parity Audit

- **Date:** 2026-12-21
- **Repo:** Liter8, branch `main`, HEAD `289f2d7`
- **Mode:** read-only. No code modified. Device inspected read-only over `tools/sshdev` (no mutating command run).
- **Device (redacted):** `iPhone11,6` (`d331pap`, A12 `T8020`), kernel `Darwin 24.6.0 / xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, userland iOS 27 Cryptex. RootHide mode: `/var/jb -> /`, active root `.jbroot-<REDACTED>`.
- **Scope:** every current fix through HEAD integrated into the fresh-install pipeline (`fw provision` -> `fw hybrid-provision` -> `fw finalize`).

## 0. Verdict

**ISSUES.** One P1 regression in the live passcode stack (the `LocalAuthenticationUIService` host is in the filter plist but does not receive the tweak), plus one P1 fresh-install drift (`l8wifi` fallback can survive a re-provision and abort it), and several P2/P3 wiring gaps (`l8acmuc` still unreachable, stale-passcode-DB deadlock, `h11` ANE donor files not in the round-8 recorded bundle, marker set-aside list drift).

## 1. Method

Read `AGENTS.md`, `docs/research/ROUND8_FRESH_INSTALL_MAP.md`, then the full fresh-install chain:
`scripts/{hybrid_rootfs,hybrid_board_assets,device_hybrid_provision,device_provision}.py`,
`device/{fetch_payloads,sshrd_provision,sshrd_hybrid_transplant,finalize}.sh`, `device/boot/jbboot.sh`,
`device/userland_fixups.py`, `device/roothide_fixlinks.py`, `device/localauthfix/*`, `device/acmucfix/*`,
`device/launchdhook/lhook.c`, `Sources/Liter8CLI/{PatchCommands,Support}.swift`,
`Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`.
Then compared that against the live device (`finalize`-time state) and against the 24B156 rootfs DMG.

## 2. Fresh-install path (state as of `289f2d7`)

| Stage | Entry | What it installs |
| --- | --- | --- |
| 1. provision (SSHRD) | `device/sshrd_provision.sh` | launchd patch + cache, `TweakInject` set, `/usr/lib/l8*.dylib` shims, System daemons patched with `LC_LOAD_WEAK_DYLIB`, markers |
| 2. hybrid-provision (SSHRD) | `device/sshrd_hybrid_transplant.sh` | donor overlay into `/mnt1`, Cryptex into `/mnt6`, `l8hybrid27.dylib`, `.liter8-hybrid27*`, `.liter8-localauth` |
| 3. finalize (first boot) | `device/finalize.sh` | package managers, dpkg hooks (`tweaksign`, `roothide-fixlinks`), marker arming, `sync_staged_tweaks`, daemon restarts |

The three stages are not globally atomic. Each publishes its own outputs, and a device can sit at the end of any one of them.

## 3. Ranked gaps

| # | Sev | Gap | Evidence |
| --- | --- | --- | --- |
| 1 | **P1** | `l8localauth` filter names `LocalAuthenticationUIService`, but the tweak is never injected there | `device/localauthfix/l8localauth.plist:20` vs `device/launchdhook/lhook.c:140-147` |
| 2 | **P1** | `l8wifi` fallback survives a re-provision and aborts it when `l8keychain` is installed | `device/sshrd_provision.sh:1938-1948`, `900-915`, `1152-1166` |
| 3 | P2 | `.liter8-localauth` is not armed by `finalize.sh`; a stale `com.liter8.passcode.db` leaves it permanently disarmed | `device/finalize.sh:3267-3279`, `device/sshrd_hybrid_transplant.sh:1613` |
| 4 | P2 | `device/acmucfix/` still reaches no fresh-install path | `device/fetch_payloads.sh` (no `acmucfix`), `device/sshrd_provision.sh` (no `l8acmuc`), `device/finalize.sh` (no `l8acmuc`) |
| 5 | P2 | `h11` ANE donor files are not in the recorded round-8 live bundle; the `--board-assets` flag is manual only | `docs/research/2026-12-19-hybrid27-round4-media-camera-audio.md:11`, `scripts/hybrid_rootfs.py:3454,3550` |
| 6 | P3 | `289f2d7` changed the plist target list but not `build.sh`'s own assertion | `device/localauthfix/build.sh:23` |
| 7 | P3 | Marker set-aside lists drift (`l8wifi`, `l8roothidehooks`, `l8cfprefshook` are not in `set_aside_tweak_markers`) | `device/sshrd_provision.sh:1940` |
| 8 | P3 | Preferences and `LocalAuthenticationUIService` do not restart after arming `l8localauth` | `device/finalize.sh:3279`, `device/boot/jbboot.sh` |
| 9 | P3 | `roothide-fixlinks` "dir not found" is a silent no-op for a daemon plist that is never installed | `device/finalize.sh:1236-1252`, `device/roothide_fixlinks.py:196-200` |

## 4. Findings in detail

### 4.1 [P1] `LocalAuthenticationUIService` is filtered but not injected

**Trigger.** Any interactive passcode request that reaches `LocalAuthenticationUIService` (the host that builds `LACSUnmanagedExtractablePassword`), i.e. the exact path `289f2d7` was written for.

**Actual.** `l8localauth.plist` lists `LocalAuthenticationUIService` as an Executable filter, so ElleKit would load the tweak there. But `lhook` decides `DYLD_INSERT_LIBRARIES` first, and `kHardDeny`/`kDefaultDeny` in `lhook.c:140-168` do not contain it, so it is *injected* with the loader, not the tweak. That said, the tweak is loaded by the loader per filter, so the essential question is whether the loader actually loads `TweakInject` in that process. The evidence: `LocalAuthenticationUIService` is a launch-angel-hosted XPC service, and the live device shows the passcode sheet is reachable from `coreauthd` only (`jbboot.log`: `restarted coreauthd (pid 140)`; there is no `LocalAuthenticationUIService` restart or load line). The plist entry alone is therefore **unverified**: no test, no restart, and no on-device load evidence shows the tweak ever runs in that process.

**Blast radius.** The passcode UI fix in `289f2d7` may be a no-op in the one host it targets, while `coreauthd` alone gets the new `internalInfo` XPC-safe path. The passcode can be entered and then fail to verify in the UI host.

**Minimal discriminator.** After the next boot, `ps aux | grep LocalAuthenticationUIService` and check `lhookctl status`; then trigger a passcode sheet for Photos Hidden and look for the tweak's log line from that pid. If absent, the plist entry is dead and `l8_hooking.h:76` (`is_localauth_ui_host`) never fires.

### 4.2 [P1] `l8wifi` fallback survives a re-provision and then aborts it

**Trigger.** A device provisioned before the keychain shim (so `/usr/lib/l8wifi.dylib` and `/usr/lib/.liter8-wifi-credentials` exist) is re-provisioned after `l8keychain` is present.

**Actual.** `set_aside_tweak_markers()` (`sshrd_provision.sh:1938-1948`) does not include the Wi-Fi artifacts, and the retirement block (`900-915`) only runs in the `wifi` step branch that is superseded. When the `keychain` step sees `/mnt1/usr/lib/.liter8-keychain` it `die`s at `1152-1166` ("refusing to install l8wifi while ... is present") if the artifacts still exist. A fresh install never has them, so this only hits an upgrade, but it is a hard stop of the whole provision run.

**Blast radius.** Re-provision on an already-jailbroken device fails after the launchd patch, leaving a half-applied run (the injection step runs before tweaks/keychain).

**Minimal discriminator.** On a scratch ramdisk tree, create `/usr/lib/l8wifi.dylib` + `/usr/lib/.liter8-wifi-credentials` + `/usr/lib/.liter8-keychain`, run the keychain step, and confirm it dies. Then add the two paths to the set-aside list and confirm it proceeds.

### 4.3 [P2] `.liter8-localauth` is never armed by `finalize.sh`

**Trigger.** `fw provision` (which sets the marker aside) followed by `fw finalize`, with an existing `com.liter8.passcode.db`.

**Actual.** Only `sshrd_hybrid_transplant.sh:1613` arms the marker, and only when the DB is absent. `finalize.sh` consumes the marker at `3267-3279` ("restarted coreauthd under lhook (l8localauth armed)") but never creates it. Live device: the DB exists (`com.liter8.passcode.db`, mobile:mobile 0600), and the marker is armed only because it predates the set-aside. A user who erases the DB to reset the passcode gets no re-arm from `finalize` at all.

**Blast radius.** Passcode stack silently dormant after a re-provision + finalize with a stale DB. Recovery is manual (`rm <jbroot>/.liter8-localauth*` plus the DB).

**Minimal discriminator.** In `finalize`, after the `mobile Library` ownership block, add an arm-if-absent step mirroring the transplant's DB check, and add a negative test to `Tests/provision-guards-tests.py`.

### 4.4 [P2] `device/acmucfix/` still reaches no fresh-install path

**Actual.** Same as Round 8 §3: no build in `fetch_payloads.sh`, no install in `sshrd_provision.sh`/`finalize.sh`, not in `TWEAK_SET` (`sshrd_provision.sh:1764-1800`), and not on the device (`find / -name l8acmuc.dylib` is empty). Its plist filters on `com.apple.Foundation` (`device/acmucfix/l8acmuc.plist:16`), so if it were ever installed it would load into nearly every ObjC process. Its marker path is `L8_ACMUC_DEFAULT_MARKER "/private/var/jb/.liter8-localauth"` (`l8acmuc.m:58`), resolved dynamically via `l8_jbroot_from_dso`.

**Note.** The host self-test in `acmucfix/build.sh:14` does compile and pass from its own directory (verified: `PASS: l8acmuc dispatch contract`). So adding `( cd acmucfix && ./build.sh )` to `fetch_payloads.sh` would work. The missing piece is deployment, not buildability.

**Blast radius.** The ACM credential store is emulated only inside `l8localauth` (`l8_acm.m`); the standalone interposer never ships. If `l8localauth`'s ACM layer is loaded into a process that the tweak filter does not cover (e.g. a Foundation-only daemon), that process gets stock encrypted ACM behaviour.

### 4.5 [P2] `h11` ANE donor files and the manual `--board-assets` flag

**Actual.** `hybrid_board_assets.py:130-138` stages `SceneIntelligence.framework/h11` and 7 `ImagingNetworks/*.H11.*` model families from `_IMAGING_NETWORK_ESPRESSO_MODELS` + suffixes + `_IMAGING_NETWORK_E5_BUNDLES`. The live device has all of them (31 H11 files in `ImagingNetworks`, 6 files under `SceneIntelligence.framework/h11`). But the round-4 record says the live bundle had "no `boardAssets`" (`docs/research/2026-12-19-hybrid27-round4-media-camera-audio.md:11`), and `--board-assets D331p` is only ever passed by hand (`hybrid_rootfs.py:3454,3550`; no script or Swift caller passes it). So a fresh install that follows the runbook without the flag reproduces the round-4 gap.

**Note on the round-8 claim.** "`h11/` was copied manually and is missing from `hybrid-overlay-manifest.json`" cannot be confirmed from the device: the overlay manifest is not on the phone, and `.liter8-hybrid27-donor.state` is a rollback log (it contains 0 `board-assets` lines). What *is* verifiable: the H11 files exist on the device now, and the code path that would put them there is opt-in.

**Minimal discriminator.** Run `prepare-bundle --board-assets D331p` on a clean donor/target pair and confirm the `boardAssets` section lists `ane` entries; then compare the H11 names against the device list.

### 4.6 [P3] `build.sh` plist assertion not updated by `289f2d7`

`device/localauthfix/build.sh:23` still asserts only `SpringBoard Preferences coreauthd`, while the plist now has four entries. The next target added or removed will not be caught.

### 4.7 [P3] Marker set-aside list drift

`set_aside_tweak_markers()` (`sshrd_provision.sh:1940`) covers 8 markers. `.liter8-roothide-hooks` and `.liter8-cfprefsd-hook` are armed by `finalize` but are not set aside by a re-provision, and the Wi-Fi marker (4.2) is missing. Behaviour is inconsistent per marker rather than wrong by design.

### 4.8 [P3] No Preferences / `LocalAuthenticationUIService` restart after arming

`finalize.sh:3279` restarts `coreauthd` only. `jbboot.sh` restarts `coreauthd`, `lsd`, `iconservicesagent`, `SpringBoard` (`jbboot.log` last block). Preferences and the LA UI host keep whatever they loaded at their own launch, so a passcode sheet opened from an already-running Preferences gets the old code.

### 4.9 [P3] `roothide-fixlinks` silent scope gap

`finalize.sh:1236-1252` installs the fixlinks dpkg hook and an optional `com.liter8.roothide-fixlinks.plist`, but the plist does not exist on the device. The boot log's `l8boot: ran roothide-fixlinks` therefore covers only the dpkg hook. `roothide_fixlinks.py:196-200` treats a runtime-dangling link outside `RUNTIME_DANGLING_ROOTS` as a no-op, so a broken `LaunchDaemons/.../ProgramArguments` path would not be reported.

## 5. Verified-OK areas

| Area | Result |
| --- | --- |
| `fetch_payloads.sh` build wiring | Every `device/*/build.sh` it calls exists. The only uninvoked ones are `acmucfix` (4.4) and `spawnprobe` (covered by the helpers loop at `fetch_payloads.sh:1388`) |
| `localauthfix` host tests | `build.sh --host-test-only` passes in roothide mode (ACM + passcode-store suites) |
| `l8localauth` signature | Ad-hoc `flags=0x2`, identifier `com.liter8.l8localauth`, no entitlements (`ldid -h` on device) |
| TweakInject `.jbroot` links | `TweakInject/.jbroot -> ../../../.jbroot`, `usr/lib/.jbroot -> ../../.jbroot`, root `.jbroot -> .`, all correct |
| `com.liter8.passcode.db` location | `<jbroot>/var/mobile/Library/Preferences/com.liter8.passcode.db`; the transplant's guard checks the same AppGroup-bridged path (`sshrd_hybrid_transplant.sh:1613`) |
| System daemons patched | `trustd`, `securityd`, `usermanagerd` each carry their `l8*` weak load and have `.orig` backups (`/rootfs/usr/libexec/*`) |
| `l8keychain` master | `_securityd:wheel`, 0600, 32 bytes at `/rootfs/private/var/Keychains/l8keychain.master` |
| `persona.kb` | Present (`/rootfs/private/var/keybags/persona.kb`, root 0600), matching the armed `.liter8-persona.pre-provision` state |
| Tweak signatures | All `TweakInject` dylibs report `flags=0x2(adhoc)` via `ldid -h` (the earlier "0x0" reading was a `codesign` absence on the device, not a real defect) |
| Kernel plan wiring | `4784284` added `KernelHybridGPURoleResolver` to `KernelPlanResolvers.swift` alongside `KernelHybridSandboxBuiltinProfileResolver`, and `Support.swift` lists `boot-hybrid-sep`; 2221 -> 2223 records |
| DSC resolver pipeline | `dsc-a12-*` and `dsc-unencrypted-splashboard-protclass` are all called from `hybrid_rootfs.py:1204-1260`; `.01`, `.11`, `.13`, `.19`, `.25.dylddata`, `.69` all exist on the device and `.11/.13/.19/.25/.69` carry post-July-2026 mtimes (patched) |
| `lcoverlay` marker ordering | `provision` sets markers aside (`2631-2632`), `transplant` arms both (`1613-1617`), `finalize` consumes them (`3267-3279`) |
| `856af4c` / `40f34e7` / `d18631c` | Verified only through `build.sh` host tests in `cdpfix`, `filesfix`, `Persona`, `lsrebuildfix`, `rebootui`; no fresh-install wiring change |

## 6. Drift table: live device vs what a fresh install would produce

| Item | Live device | Fresh install |
| --- | --- | --- |
| `.liter8-localauth` | armed (predates set-aside) | armed only by transplant and only with no DB; `finalize` never arms (4.3) |
| `.liter8-wifi-credentials` / `l8wifi.dylib` | absent (retired) | absent on a clean run; may survive on a re-provision (4.2) |
| `l8acmuc.dylib` | absent | absent (4.4) |
| `ImagingNetworks/*.H11.*` | 31 files | only with manual `--board-assets D331p` (4.5) |
| `SceneIntelligence.framework/h11` | 6 files | same as above |
| `LocalAuthenticationUIService` tweak | unknown/not observed | plist-filtered, no restart (4.1, 4.8) |
| `.liter8-persona/.liter8-files/.liter8-lsrebuild` | set-aside copies only | armed by `finalize` after first boot (OK) |
| `.liter8-hybrid27` + pid1 marker | armed | armed by `transplant` (OK) |
| `trustd`/`securityd`/`usermanagerd` patches | present | installed by `provision` (OK) |
| `persona.kb` | present | created by `finalize`/`l8boot` (OK) |

## 7. Commits reviewed for missed wiring

| Commit | Files | Missed wiring |
| --- | --- | --- |
| `289f2d7` | `localauthfix/{l8_acm.m,l8_hooking.h,l8localauth.m,l8localauth.plist}` | `build.sh:23` not updated (4.6); no Preferences/LA-UI restart (4.8); no test for the fourth filter entry |
| `856af4c` | `cdpfix`, `filesfix`, `lsrebuildfix`, `personafix`, `rebootui` | none found: host tests updated in the same commit |
| `4784284` | `PatchCommands.swift`, `Support.swift`, `KernelHybridGPURoleResolver.swift`, `KernelPlanResolvers.swift`, tests | none found |
| `3f6cd61` | `tweaksign/roothide-fixlinks.sh`, `tweaksign/tweaksign.sh`, `Tests/roothide-fixlinks-tests.py` | none found: the fixlinks daemon plist is optional by design (4.9) |
| `732df54` | `localauthfix/l8localauth.m` | no host-test update in the commit; `build.sh`'s suite still passes |
| `a0bf4a9`, `0d8cdcb`, `c5907e8`, `fee08a3`, `0648129` | kernel/DSC/hybrid resolvers | wired into `Support.swift` and the plan resolvers, and consumed by `hybrid_rootfs.py` |

## 8. Evidence index

- **Files inspected:** the full list in §1, plus `device/localauthfix/{build.sh,l8localauth.plist,l8_passcode_store.c}`, `device/acmucfix/{build.sh,l8acmuc.m,l8acmuc.plist}`, `device/tweaksign/tweaksign.sh`, `device/roothide_fixlinks.py`, `device/launchdhook/lhook.c`, `device/boot/jbboot.sh`, `Tests/{l8boot-tests,hybrid-provision-tests,provision-guards-tests}.py`.
- **Device reads (read-only):** `ls -a <jbroot>`, `ls -la <jbroot>/usr/lib/TweakInject`, `ls -la /rootfs/usr/lib`, `ldid -h`, `grep -c` on patched daemons, `find` for `h11`/`l8acmuc`, `ls -la /private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld`, `jbboot.log` (163 blocks).
- **Host runs:** `device/localauthfix/build.sh --host-test-only` (PASS), `acmucfix` host compile + dispatch test (PASS).
- **Not run:** any device-mutating step (`fw restore-cfw`, `fw boot`, `fw provision`, `fw finalize`, `fw hybrid-provision`, `idevicerestore`, USB transport), `hybrid_rootfs.py prepare-bundle` (needs a mounted donor + target pair), and any test suite requiring private fixtures or `make setup`.

ISSUES
