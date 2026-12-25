# Round 8 — Fresh-Install Integration Map & Regression Audit (Hybrid iOS 27, iPhone XS Max)

- **Date:** 2026-12-20
- **Repo:** Liter8, branch `main`, head `0d8cdcb`
- **Mode:** read-only mapping/audit. No code modified. Device accessed read-only over `tools/sshdev`.
- **Device (redacted):** `iPhone11,6` (`d331pap`, A12 `T8020`), kernel `Darwin 24.6.0 / xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020` (22H390 lineage), userland `iPhone OS 27.2.1 (24B156)`, RootHide mode (`/var/jb` absent, `.jbroot-<HEX>` present), `lhook` enabled for this boot.

## 0. Executive summary

1. **The fresh-install path is two-stage: `fw provision` (SSHRD) then `fw finalize` (first boot).** A third, optional stage `fw hybrid-provision --experimental --hybrid-bundle <dir>` transplants the iOS 27 userland + runtime overlay.
2. **Most `device/` payloads never reach a clean install by themselves.** Only 20 tweak payloads are listed in the `TWEAK_SET` table of `device/sshrd_provision.sh`, and only 4 host tools are listed in `runtime-overlay` specs and the `REQUIRED_JBTOOLS` list. Everything else in `device/*/` is either a dependency of one of those (compiled by `fetch_payloads.sh`) or is unreferenced by the fresh-install scripts.
3. **The live device shows the consequence:** the launchd hook and `systemhook.dylib` exist only under `/rootfs/usr/lib` (a RootHide-visible view of the real System volume), and `TweakInject/` contains only the `TWEAK_SET` tweaks plus a few third-party ones. Every marker for the hybrid-provisioned shims (`.liter8-keychain`, `.liter8-trustd`, `.liter8-usermanager`, `.liter8-fdr-sik-bypass`, `.liter8-remotepairing-fallback`) is a `-rw-------` file in that rootfs view, which `l8hybrid27_trusted_marker_file()` rejects (`S_IWGRP|S_IWOTH` is clear but uid/mode enforcement differs per consumer; see §5).
4. **Highest-impact gap: `device/acmucfix/` is not in any fresh-install path.** `l8acmuc.dylib` is neither built by `fetch_payloads.sh` nor installed by `sshrd_provision.sh`/`finalize.sh`, yet it is the ACM user-client interposer for the RootHide passcode stack (gated on `<jbroot>/.liter8-localauth`).
5. **`fw finalize` arms several markers that `fw provision` partially disarms.** `set_aside_tweak_markers()` in `sshrd_provision.sh` renames `.liter8-localauth`, `.liter8-persona`, `.liter8-files`, `.liter8-lsrebuild`, `.liter8-icloud`, `.liter8-sep-ctkd`, `.liter8-real-activate`, `.liter8-hybrid27` to `*.pre-provision`, and only `finalize.sh` re-arms them. A fresh install which stops after `fw provision` therefore has all of those features disabled by design.

## 1. Fresh-install path (source trace)

| Layer | File | What it decides |
| --- | --- | --- |
| CLI | `Sources/Liter8CLI/Liter8Command.swift`, `FirmwareCommands.swift` | `fw` subcommands: `prepare`, `prepare-rootfs`, `make-cfw`, `restore-cfw`, `get-rd`, `boot-rd`, `provision`, `hybrid-provision` (`--experimental`, `--hybrid-bundle`, `--runtime-dir`, `--sync-cryptex`, `--rollback`), `get-boot`, `boot`, `finalize` (`--with-sep`), `setup-shell`, `setup-debugger`, `userspace-reboot`, `root hide` |
| Runner | `Sources/Liter8CLI/FirmwareWorkflowRunner.swift` | Validates firmware/board identity from the real `BuildManifest.plist`; refuses ambiguity |
| Script map | `Sources/Liter8CLI/FirmwareScriptRunner.swift:16-28` | `bootstrap`,`provision`,`finalize`,`setup-shell`,`setup-debugger` -> `device_provision.py`; `hybrid-provision` -> `device_hybrid_provision.py` |
| Profile | `Sources/Liter8Core/Firmware/IPSWManifest.swift:925-946` | `iphone11,6-d331pap-22H390` is `validationState: .reviewed`, `launchdSHA256`, `launchdCacheSHA256`, `launchdCacheDaemonCount: 628`, `setupControllerMethodCount: 58` |
| Context | `Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift` | Exports `LITER8_LAUNCHD_SHA`, `LITER8_LAUNCHD_CACHE_SHA`, `LITER8_LAUNCHD_CACHE_DAEMONS`, `LITER8_SETUP_METHODS`, `LITER8_SELF`, resource dir |
| Host runtime | `scripts/device_provision.py:98-160` | Copies `device/` into `<state>/device-runtime/workflow`, symlinks `tools/`, `payloads/ssh.tar.gz`, `payloads/oslog`; verifies bootstrap/oslog SHA-256 |
| Provision | `device/sshrd_provision.sh` | Steps: `mounts ticket setup userland pairing wifi keychain truststore usermanager cellular screentime injection tweaks cache jbtools logging sileo resolv apps hybrid27 verify` |
| Hybrid host | `scripts/device_hybrid_provision.py` | Validates `hybrid-bundle.json` (`schema:1`, `omit_cryptex1_canary:true`, `checkOnly` not true, `cryptexManifest`/`overlayManifest` are files) then dispatches `device/sshrd_hybrid_transplant.sh` |
| Hybrid bundle | `scripts/hybrid_rootfs.py` (`prepare-bundle`, `donor-overlay`, `pack-root-tar`, `validate`, `verify`) | Builds the cryptex manifest + donor overlay manifest from the boot and userland rootfs |
| Hybrid device | `device/sshrd_hybrid_transplant.sh` | Donor overlay into `/mnt1`, Cryptexes into `/mnt6`, runtime-overlay payloads, `l8hybrid27.dylib`, markers |
| Finalize | `device/finalize.sh`, `device/userland_fixups.py`, `device/add_jbboot.py` | Post-first-boot: package managers, dpkg hooks, tweaksign, SEP shims (`--with-sep`), marker arming, daemon restarts |

## 2. What a fresh hybrid install actually installs

### 2.1 System volume (`/`, RW only in SSHRD as `/mnt1`; live read-only view `/rootfs`)

| Payload | Source (build step) | Install path | Loader/filter | Marker/gate | Verify step |
| --- | --- | --- | --- | --- | --- |
| `launchd.hooked` | `fetch_payloads.sh injection` (`launchdhook/patch_launchd.py` + `resign_pagehashes.py` + `verify_diff.py`) | `/sbin/launchd` | weak-load `/usr/lib/lhook` | `launchd_unsecure_cache=1` boot-arg | `sshrd_provision.sh:1586-1600` hash + `verify_diff` + `codesign -v` |
| `lhook.dylib` | `launchdhook/build.sh` | `/usr/lib/lhook` | PID 1 spawn interposer | `<jbroot>/.lhook_enabled` (per boot) + `.lhook_autoenable` | hash readback + signing |
| `systemhook.dylib` | `launchdhook/build.sh` | `/usr/lib/systemhook.dylib` | per-process `DYLD_INSERT_LIBRARIES` | lhook filter/denylist | hash readback |
| `l8hybrid27.dylib` | `hybrid27fix/build.sh` (needs iPhoneOS SDK) | `/usr/lib/l8hybrid27.dylib` | interposer (`__DATA,__interpose`) | `/usr/lib/.liter8-hybrid27-pid1` (System) AND `<jbroot>/.liter8-hybrid27` (Data) | `sshrd_hybrid_transplant.sh:1586-1595` readback SHA-256 |
| `l8coreauth`, `l8fdr`, `l8keychain`, `l8pair`, `l8remotepairing`, `l8trustd`, `l8usermanager` | each `device/*fix/build.sh` via `fetch_payloads.sh` | `/usr/lib/l8*.dylib` | donor/system dylib replacement | `.liter8-keychain`, `.liter8-trustd`, `.liter8-usermanager`, `.liter8-fdr-sik-bypass`, `.liter8-remotepairing-fallback` | per-marker `note` in `sshrd_provision.sh verify` |
| `dropbear`, `dropbearkey` | `fetch_payloads.sh` | `/usr/local/bin/` | launchd job `com.dropbear` | signed cache entry | cache daemon-count check |
| `jbboot.sh` | `device/boot/jbboot.sh` | `/usr/local/bin/jbboot.sh` + `<jbroot>/bin/jbboot.sh` | launchd job `com.jbboot` (`/bin/sh` + script) | cache entry | `verify_jbtool_sha` |
| `l8boot`, `ddiwatch`, `pfwatch`, `l8roothide`, `l8reboot`, `personaalloc`, `sbextissue`, `lhookctl` | `fetch_payloads.sh helpers` / `injection` | `/usr/local/bin/` and `<jbroot>/usr/bin/lhookctl` | per-boot helpers | `.lhook_autoenable` | `verify_jbtool_sha` |
| `launchd.plist` cache | `fetch_payloads.sh cache` + `patch_launchd_cache.py` + `add_jbboot.py` + `add_ddi_services.py` + `patch_watchdogd_job.py` | `/System/Library/xpc/launchd.plist` | launchd | `.sig` preserved | 628+3 daemons, `com.dropbear`/`com.jbboot`/`com.liter8.ddi-services` job hashes |

### 2.2 Data volume / RootHide jbroot (`<jbroot>/usr/lib/TweakInject` in SSHRD; live `/usr/lib` view)

`TWEAK_SET` in `device/sshrd_provision.sh:1768-1800` (roothide branch). 20 entries, each `dylib` + `plist`:

| Tweak | Plist filter (Executables/Bundles) | Marker |
| --- | --- | --- |
| `l8localauth` | `SpringBoard Preferences coreauthd` | `<jbroot>/.liter8-localauth` |
| `l8persona` | `installd installcoordinationd appstored` | `.liter8-persona` |
| `l8files` | `fileproviderd LocalStorageFileProvider Files Downloads com.apple.DocumentManagerCore.Downloads com.apple.Document...` (+ Safari/DocumentsApp bundles) | `.liter8-files` |
| `l8lsrebuild` | `trollstorehelper TrollStoreLite` | `.liter8-lsrebuild` |
| `l8icloud` | `akd accountsd` | `.liter8-icloud` |
| `l8cdp` | `Preferences Setup akd accountsd` | (none) |
| `l8ctkd` | (ctkd) | `.liter8-sep-ctkd` |
| `l8act` | `mobileactivationd` | `.liter8-real-activate` |
| `l8rebootui` | `Preferences` | (none) |
| `l8roothidehooks` | `SpringBoard lsd` | `.liter8-roothide-hooks` (finalize) |
| `l8cfprefshook` | `cfprefsd` | `.liter8-cfprefsd-hook` (finalize; **left unarmed on A12 T8020 PPL**, `finalize.sh:1795-1800`) |

### 2.3 Idempotent vs one-shot

| Step | Nature | Evidence |
| --- | --- | --- |
| `prepare_runtime()` copy of `device/` | **idempotent** (refresh each run, keeps `payload/`, `boot/work`) | `device_provision.py:124-140` |
| `fetch_payloads.sh` | **idempotent** (hash-verified cache; reuses verified `payload/`) | `fetch_payloads.sh:237-258` |
| `sshrd_provision.sh` mounts/ticket | per-run (SSHRD only) | refuses normal-boot iOS |
| `injection` (launchd patch) | **one-shot-ish** (recognises already-hooked image) | `launchd.hooked-legacy` recognition branch |
| `tweaks` | **idempotent** (hash-checked staging + `mv -f`) | `sshrd_provision.sh:1989-2035` |
| `set_aside_tweak_markers()` | **destructive to markers** (renames to `*.pre-provision`) | `sshrd_provision.sh:1935-1955` |
| `hybrid-provision` donor overlay | **idempotent-ish** (`donor.state` tracks originals; rollback restores) | `sshrd_hybrid_transplant.sh:322-404` |
| `hybrid-provision` markers | **one-shot arms**; `--rollback` disarms both | `sshrd_hybrid_transplant.sh:288-404, 1611-1647` |
| `finalize.sh` markers | **idempotent** (checks then arms if ABSENT) | `finalize.sh:2706-2745, 2500-2545` |
| `finalize.sh` package installs | **idempotent** (dpkg state) | `finalize.sh` apt sections |

## 3. Payloads in `device/` that are NOT in the fresh-install path

| Directory | Why it is not reached | Consequence |
| --- | --- | --- |
| `device/acmucfix/` | No `fetch_payloads.sh` build, no `sshrd_provision.sh`/`finalize.sh` install line (`grep -rn l8acmuc` finds only its own source and the runtime copy) | ACM credential-store interposer never reaches a clean install; RootHide passcode/ACM emulation silently absent even when `.liter8-localauth` is armed |
| `device/launchctl/` | Installed only via `install_bootstrap.sh:55` (`LAUNCHCTL=launchctl/launchctl`), i.e. the bootstrap step, not the hybrid step | A hybrid-only install without `fw bootstrap` keeps stock launchctl |
| `device/shell/` | Only used by `setup_shell.sh` (`fw setup-shell`) | Not installed by `provision`/`finalize` |
| `device/common/` | Header only (`l8_jbroot.h`), compiled into payloads | n/a |
| `device/tweaksign/` | Used by `finalize.sh` (dpkg hook), not by `provision` | Fine; one-shot after first boot |
| `device/hybrid27fix/`, `device/roothidehooks/`, `device/cfprefshook/`, `device/libroot/` | Built by `fetch_payloads.sh`, deployed by `provision`/`hybrid-provision` | n/a |

## 4. Markers whose default could leave a feature disabled after a fresh install

| Marker | Default after `fw provision` | Who arms it | Risk |
| --- | --- | --- | --- |
| `.liter8-hybrid27` (+ `/usr/lib/.liter8-hybrid27-pid1`) | **Set aside** to `*.pre-provision` by `sshrd_provision.sh:2631-2641` | `fw hybrid-provision` | `l8hybrid27.dylib` installed but dormant until hybrid-provision runs again |
| `.liter8-localauth` | **Set aside** (`set_aside_tweak_markers`, `sshrd_provision.sh:1940`) | `finalize.sh` or `hybrid-provision` (`sshrd_hybrid_transplant.sh:1613-1617`) | Passcode/coreauth hooks off after a fresh provision until one of them runs. `hybrid-provision` refuses to arm if `com.liter8.passcode.db` exists |
| `.liter8-persona`, `.liter8-files`, `.liter8-lsrebuild`, `.liter8-icloud`, `.liter8-sep-ctkd`, `.liter8-real-activate` | **Set aside** | `finalize.sh` | Feature disabled until finalize runs |
| `.liter8-roothide-hooks`, `.liter8-cfprefsd-hook` | Absent | `finalize.sh` (cfprefsd deliberately not armed on A12) | RootHide hiding hooks absent until finalize |
| `.lhook_autoenable` | Present on the live device | `finalize.sh:2506-2545` | If absent, injection needs a manual `lhookctl enable` each boot |
| `.liter8-keychain`, `.liter8-trustd`, `.liter8-usermanager`, `.liter8-fdr-sik-bypass`, `.liter8-remotepairing-fallback` | `-rw-------` root:wheel | `sshrd_provision.sh` markers | Several shims require a mode/uid predicate; `l8hybrid27_trusted_marker_file()` rejects group/other writable but accepts 0600. Other consumers may require 0644 |

## 5. Live device grounding (read-only)

Commands (via `tools/sshdev`, no mutation):
`ls -la /rootfs/usr/lib`, `ls -la /rootfs/usr/local/bin`, `ls -la /usr/lib/TweakInject`, `ls -a <jbroot>`, `lhookctl status`, `cat /private/var/mobile/jbboot.log`, `mount`, `ps aux`.

Key observed lines:
- Mounts: `devfs on /dev`, `/dev/disk1s6 on /private/preboot`, `/dev/disk1s2 on /private/var`, `/dev/disk1s1 on / (apfs, sealed, read-only)`. The System volume is read-only in normal boot.
- `/rootfs/usr/lib`: `lhook` (288080), `systemhook.dylib` (133216), `l8coreauth.dylib`, `l8fdr.dylib`, `l8hybrid27.dylib` (168816), `l8keychain.dylib`, `l8pair.dylib`, `l8remotepairing.dylib`, `l8trustd.dylib`, `l8usermanager.dylib`; markers `.liter8-fdr-sik-bypass`, `.liter8-hybrid27-donor.state`, `.liter8-hybrid27-pid1`, `.liter8-hybrid27-trace`, `.liter8-keychain`, `.liter8-remotepairing-fallback`, `.liter8-trustd`, `.liter8-usermanager`.
- `/rootfs/usr/local/bin`: `ddiwatch dropbear dropbearkey jbboot.sh l8boot l8reboot l8roothide lhookctl personaalloc pfwatch sbextissue`.
- `<jbroot>/usr/lib/TweakInject`: the `TWEAK_SET` tweaks (`l8act`, `l8cdp`, `l8cfprefshook`, `l8ctkd`, `l8files`, `l8icloud`, `l8localauth`, `l8lsrebuild`, `l8persona`, `l8rebootui`, `l8roothidehooks`, `l8usermanager`) plus third-party `PreferenceLoader`, `SpeedAds2k26`, `iCleanerProCrack`.
- `<jbroot>` markers: `.liter8-hybrid27`, `.liter8-localauth`, `.liter8-roothide-hooks`, `.liter8-sileo-registered`, `.liter8-system-apps-registered`, plus `*.pre-provision` copies. No `.liter8-cfprefsd-hook` (expected on A12).
- `lhookctl status`: `enabled for this boot (roothide: /private/var/containers/Bundle/Application/.jbroot-...)`.
- `jbboot.log`: 162 `=== jbboot start ===` blocks. Last block shows `persona 99 created`, `l8boot: injection enabled for this boot`, `restarted coreauthd/lsd/iconservicesagent/SpringBoard`, and known non-fatal errors: `roothide-fixlinks: dirname: command not found`, `tweaksign: ldid not found`, `com.apple.atrun.plist: Service is disabled / Bootstrap failed: 119`.
- `ps aux`: `pfwatch` (pid 44) and `ddiwatch` (pid 75) running, `SpringBoard` (pid 373), `backboardd` (pid 72), two `dropbear` processes.

## 6. Previously fixed features (rounds 1-7) and their regression checks

Source: `docs/research/2026-12-19-hybrid27-round*-*.md` and the Round 7 master inventory (`...round7-gap-inventory.md`). Statuses as recorded there.

| Area | Fix (ID) | Status in round7 inventory | Regression check that would catch a break |
| --- | --- | --- | --- |
| IOSurfaceShared map stride | K-1 (`d990e9c`) | UNVERIFIED | `verify_slot_stride` delta `0xd0`, `allows == 1`, `ycbcr == 7`; `r6_nil_tex_probe2` `nNil=0` |
| IOSurfaceTransaction/fence ABI | K-2 (`d990e9c`, `1631b79`) | UNVERIFIED | `trap[10..12]`/`sel[58]` round-trip, 0 `IOSurfaceQueryTransactionList` faults during drag |
| IOMFB SwapEnd bytes | K-3 | UNFIXED | brightness/EDR/blit parity |
| QuartzCore metallib A12 slice | K-4 | UNFIXED | AIR JIT compile count at boot |
| Kernelside sandbox builtin profile | `c5907e8`, `0d8cdcb` | new | `boot-hybrid-sep` record count (`2221`) via `make test-e2e`/fixtures |
| A12 telephony/camera capability resolvers | `fee08a3`, `0648129` | new | release fixture tests; `fw resolve inspect` on real kernelcache |
| `l8localauth` XPC reply + LACPasscode | `74c54f0`, `fca7eea` | UNVERIFIED | passcode unlock, `coreauthd` restart, `.liter8-localauth` armed |
| `l8reboot` pin / transplant pins | `b758f82` | fixed (was Round 7 §3.2 #1) | `/private/var/root/.liter8/l8reboot.sha256` matches `/usr/local/bin/l8reboot`; `l8reboot status` returns `JAILBROKEN ... lhook_session=on` |
| `su`/PAM root password sync | B-1 (`1f4281d`) | FIXED | `su root` succeeds; `pwd.db` rebuild in finalize |
| RootHide default whitelist + narrow lhook scope | `20a5795` | new | `lhookctl status` blacklist mode; third-party app injection absent |
| Sileo/Irisin registration | `.liter8-sileo-registered`, `.liter8-system-apps-registered` | live | Both markers present; `uicache -p` succeeds |
| Preboot Cryptex sync + subcache `.19` | W-1 (`256e5e8`) | FIXED | `--check` verifies headers; `24B156` DSC `.19` present |
| `--sync-cryptex` / `--runtime-dir` CLI | W-2 (`ff67479`) | FIXED | `fw hybrid-provision --help` lists both |
| VirtualAudio A12 ProductID 24/25 | A-1 (`2a56918`, `f8a216b`) | UNVERIFIED | all 9 VirtualAudio factory bundles carry ProductID 24/25 |
| Camera DisparityV3/UB, AppleVideoEncoder/MCTF | C-2 (`dd06c11`) | UNVERIFIED | `prepares-bundle` stages the bundles; `videocodecd` loads `AVEEncoderRegister` |
| Launchd injection / lhook spawn paths | R-1..R-11 | mostly UNVERIFIED/PARTIAL | `lhookctl status` enabled, spawn log `/mnt2/tmp/h27-spawn.log`, restart of coreauthd/lsd/SpringBoard in `jbboot.log` |
| Kernel hybrid plan composition | `0d8cdcb` | new | `make test-e2e` (uncached production kernel plan) |

## 7. Gaps with concrete consequences and verification

1. **`device/acmucfix/` unreachable.**
   - Consequence: on a clean install the ACM interposer is absent, so the passcode/ACM path relies on `l8localauth` alone.
   - Verify: `grep -rn 'l8acmuc\|acmucfix' device/fetch_payloads.sh device/sshrd_provision.sh device/finalize.sh` returns nothing (confirmed); on device `find / -name 'l8acmuc.dylib'` (read-only) returns nothing.
2. **Markers set aside by `provision` and only re-armed by `finalize`/`hybrid-provision`.**
   - Consequence: after `fw provision` alone, hybrid27, localauth, persona, files, lsrebuild, icloud, ctkd, act are dormant.
   - Verify: `ls -a <jbroot> | grep liter8` shows `*.pre-provision` and no armed markers (confirmed on device for the set-aside copies).
3. **`l8hybrid27.dylib` installed but gated by two markers.**
   - Consequence: if `/usr/lib/.liter8-hybrid27-pid1` is missing (e.g. after a provision run that set it aside), the shim silently forwards to stock.
   - Verify: `ls -la /usr/lib/.liter8-hybrid27-pid1 <jbroot>/.liter8-hybrid27` (both present on the live device).
4. **`l8cfprefshook` never armed on A12.**
   - Consequence: intended (PPL), but it means `cfprefsd` redirection is unavailable on this device class; a fresh install on A13 would arm it.
   - Verify: `finalize.sh` log line `A12 T8020 PPL lacks kernel-codesign-invalid`.
5. **`com.apple.atrun.plist` bootstrap failure 119.**
   - Consequence: non-fatal, but noisy; RootHide `launchctl` double-prefixes `<jbroot>` (`l8boot.c:693-713`).
   - Verify: `jbboot.log` line `Bootstrap failed: 119`.

## 8. Evidence index

- Files inspected: `Sources/Liter8CLI/{Liter8Command,FirmwareCommands,FirmwareScriptRunner,FirmwareWorkflowRunner}.swift`, `Sources/Liter8Core/Firmware/{IPSWManifest,FirmwareWorkflowContext}.swift`, `scripts/{device_hybrid_provision,device_provision,hybrid_rootfs}.py`, `device/{sshrd_provision,sshrd_hybrid_transplant,finalize,fetch_payloads}.sh`, `device/{add_jbboot,userland_fixups}.py`, `device/boot/jbboot.sh`, `device/hybrid27fix/l8hybrid27.c`, `device/acmucfix/{build.sh,l8acmuc.m}`, `device/reboot/l8reboot-wrapper.sh`, `docs/research/2026-12-19-hybrid27-round7-boot-persistence.md`, `docs/research/2026-12-19-hybrid27-round7-gap-inventory.md`.
- Commands: `git log --oneline`, `grep -n ...` on the above, `tools/sshdev '<read-only command>'`.
- Not run: any device-mutating step (`fw restore-cfw`, `fw boot`, `fw provision`, `fw finalize`, `fw hybrid-provision`, `idevicerestore`, USB transport). Those are marked unverified here.

PASS
