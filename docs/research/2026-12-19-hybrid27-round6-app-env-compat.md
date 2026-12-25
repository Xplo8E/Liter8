# Hybrid iOS 27 Round 6 — App Environment Exposure & Isolation (`app-env-compat-capcut`)

- **Date:** 2026-12-19
- **Target:** iPhone XS Max (`iPhone11,6`, `d331pap`), iOS 27.2.1 (`24B156`) userland on iOS 18.7.12 (`22H390`, `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`) kernel, RootHide dual-container layout (`.jbroot-<16HEX>` + AppGroup `.jbroot-<16HEX>`), Round 5 `boot-hybrid-sep` + `normal-hybrid-sep`.
- **Scope note:** This investigation intentionally did **not** disassemble or reverse-engineer CapCut's closed-source binary and proposes **no** app-specific hooks or bypasses. All findings below are concrete, directly measured exposures in Liter8's own launchd/spawn, Seatbelt, `TweakInject`, `l8hybrid27`, `l8roothidehooks`, and System-volume layers, along with a general architectural isolation fix benefiting all third-party App Store apps.

---

## 1. Executive Summary

Even with **zero third-party tweaks installed** (all 12 dylibs in `<jbroot>/usr/lib/TweakInject/` are Liter8 system-daemon shims), the live device injects **7 Liter8 / RootHide Mach-O images** into ordinary App Store apps, mints and consumes **3 Seatbelt extensions exposing `.jbroot-<16HEX>`** inside the app sandbox, leaves `l8roothidehooks` hiding **inactive for every app**, and keeps several diagnostic/marker files world-readable on `/usr/lib` and `/private/var/tmp`.

Because `etc/roothide.blacklist` has `0` entries and `RootHideConfig.plist` is absent, `lhookctl blacklist check` reports `ALLOWED (injected)` for every installed user app (`TikTok.app`, `CapCut.app`, `Discord.app`, `Runner.app`, `prod.app`). In addition, a bug in `device/launchdhook/lhook.c` keeps `/usr/lib/l8hybrid27.dylib` injected even when `lhookctl disable` or `DISABLE_TWEAKS=1` is set — and leaks `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` unscrubbed into `environ` when `inject == 0`.

---

## 2. Live Evidence & Exposure Vectors

### 2.1 Seven Liter8 / RootHide images mapped into ordinary apps (live `.ips` proof)

Parsed `usedImages` from live crash reports in `/private/var/mobile/Library/Logs/CrashReporter/` (host-side JSON parsing; exact randomized `.jbroot-<16HEX>` redacted):

| Crash report | Total images | Liter8 / RootHide images mapped |
| --- | --- | --- |
| `Discord-2026-12-19-150427.ips` (App Store app, same spawn path as `CapCut.app`) | 36 | `/usr/lib/lhook`, `/usr/lib/systemhook.dylib`, `/usr/lib/l8hybrid27.dylib`, `/private/var/containers/Bundle/Application/.jbroot-<16HEX>/usr/lib/roothideinit.dylib`, `.../usr/lib/ellekit/libinjector.dylib`, `.../usr/lib/libroothide.dylib`, `.../usr/lib/TweakInject/l8files.dylib` |
| `Measure-2026-12-19-180522.ips` (Apple app) | 31 | Same 7 images (including `l8files.dylib`) |
| `Preferences-2026-12-19-180354.ips` (Apple Settings) | 47 | Same 6 base images + `l8cdp.dylib`, `l8files.dylib`, `l8localauth.dylib`, `l8rebootui.dylib` |

*(Note: `PosterBoard`, `mediaanalysisd`, `videocodecd`, and `TikTok` `.ips` reads hit transient Dropbear SSH connection throttling during the sequential loop and were not read.)*

On live `CapCut.app`, `lhookctl blacklist check CapCut.app` returns `ALLOWED (injected)`, and `CapCut.app/Info.plist` is `28,220` B (well below the 256 KB limit in `lhook_blacklist.h:26`), so it follows the identical `xpcproxy` -> `lhook` injection path as `Discord.app`. Direct runtime `usedImages` observation for `CapCut.app` itself was **not** captured (no `CapCut*.ips` exists in CrashReporter).

### 2.2 Empty blacklist & default-open policy (live `lhookctl` proof)

- `lhookctl status`:
  - `enabled for this boot (roothide: /private/var/containers/Bundle/Application/.jbroot-<16HEX>)`
  - `appgroup: /private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>`
  - `blacklist: mode=blacklist file_entries=0 plist=absent plist_blocked=0 plist_allowed=0`
- `<jbroot>/var/mobile/Library/RootHide/` contains only `varCleanRules.plist` and `varCleanRules-custom.plist` (`RootHideConfig.plist` is absent).
- `<jbroot>/usr/lib/TweakInject/` contains **zero** third-party tweaks — only `l8act`, `l8cdp`, `l8cfprefshook`, `l8ctkd`, `l8files`, `l8icloud`, `l8localauth`, `l8lsrebuild`, `l8persona`, `l8rebootui`, `l8roothidehooks`, `l8usermanager`.
- Active markers on the live device:
  - System: `/usr/lib/.liter8-hybrid27-pid1` (`0644`), `/usr/lib/.liter8-hybrid27-trace` (`0644`), `/usr/lib/.liter8-hybrid27-donor.state` (`0644`, 21,238 B).
  - `<jbroot>`: `.lhook_enabled` (36 B current boot UUID), `.lhook_autoenable`, `.liter8-hybrid27`, `.liter8-roothide-hooks` (`l8files` / `l8icloud` / `l8localauth` / `l8persona` / `l8real-activate` / `l8sep-ctkd` / `l8lsrebuild` are all renamed `.pre-provision`).
- Confirmed **clean** RootHide layout invariants on live device: `/var/jb`, `/private/var/jb`, `/Applications/Sileo.app`, `/Applications/irisin.app`, `/tmp/bin`, and `/tmp/usr` are all absent.

### 2.3 Unconditional multi-dylib injection & 3 Seatbelt grants (`device/launchdhook/lhook.c`)

1. **`inject` is true for every non-denied, non-blacklisted app** (`device/launchdhook/lhook.c:466-471, 1056`):
   `any_payload_exists()` returns `1` whenever `TweakLoader.dylib`, `/usr/lib/systemhook.dylib`, OR `/usr/lib/l8hybrid27.dylib` exists.
2. **All three System dylibs are inserted into every injected spawn** (`lhook.c:812-814`):
   - `/usr/lib/lhook`: keeps `__DATA,__interpose` active on `posix_spawn`, `posix_spawnp`, `sysctlbyname`, `fchownat`, `abort_with_reason`, `_os_assert_log`, `__assert_rtn` (`lhook.c:1452-1460`).
   - `/usr/lib/systemhook.dylib`: `device/launchdhook/systemhook_icon.c:90` returns immediately for every process except `iconservicesagent`, yet remains permanently mapped in every app's dyld image list.
   - `/usr/lib/l8hybrid27.dylib`: keeps 5 `__DATA,__interpose` hooks live (`sysctlbyname`, `IOConnectCallMethod`, `IOConnectCallScalarMethod`, `IOConnectCallStructMethod`, `IOServiceMatching`; `device/hybrid27fix/l8hybrid27.c:954-958`). None of its documented consumers are third-party App Store apps:
     - `hw.jetsam_properties_product_type` / `hw.mempath`: PID 1 `/sbin/launchd` (already interposed inside `/usr/lib/lhook:1130-1200`).
     - `AppleKeyStore` selector `12` (`5->4->3`): AKS callers (and Round 5 `KernelHybridAKSPassthroughResolver.swift` handles selector `12` in-kernel).
     - `IOMobileFramebuffer::_kern_SwapEnd` selector `5` (`0x6e0 -> 0x514`): compositor (`backboardd`, per `docs/research/IOS27_A12_IOMFB_AGX_ABI.md`).
     - `IOServiceMatching("AHSFirmwareReadyNotifier")`: `audiomxd` / `com.apple.audio.hapticd` (per `docs/research/2026-12-19-hybrid27-round5-audio-haptics.md:95`).
3. **Three Seatbelt bearer tokens open `.jbroot-<16HEX>` inside every App Store app** (`lhook.c:104-112, 863-899, 1651-1655, 1698`):
   - `com.apple.app-sandbox.read` on primary `/private/var/containers/Bundle/Application/.jbroot-<16HEX>`
   - `com.apple.sandbox.executable` on primary `<jbroot>`
   - `com.apple.app-sandbox.read-write` on secondary `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>`
   Under stock Seatbelt, an App Store app cannot inspect `.jbroot-<16HEX>`; consuming these tokens inside the app grants it read/exec/write access to the randomized RootHide containers.
4. **Unconditional `dlopen` of `roothideinit.dylib` and `TweakLoader.dylib` (`libinjector.dylib`)** (`lhook.c:1705-1719`):
   Even when zero `TweakInject/*.plist` filters match, `roothideinit.dylib`, `ellekit/libinjector.dylib`, and `libroothide.dylib` are mapped with `RTLD_NOW | RTLD_GLOBAL`, directly disclosing the `.jbroot-<16HEX>` path via `_dyld_get_image_name()`.

### 2.4 `add_hybrid27` bypasses `lhookctl disable` / `DISABLE_TWEAKS=1` and leaks `DYLD_INSERT_LIBRARIES`

In `device/launchdhook/lhook.c:1041, 1055-1058, 815-820`:

```c
int hybrid27_pid1_active = !jbroot_conflict && hybrid27_pid1_on;
...
int inject = session_on && !target_denied && !disable_tweaks && any_payload_exists(jbroot);
int add_hybrid27 = !jbroot_conflict && !target_denied && hybrid27_dylib_trusted() &&
                   (hybrid27_pid1_active || (session_on && hybrid27_should_inject(jbroot)));
```

- Because `/usr/lib/.liter8-hybrid27-pid1` is present on hybrid boots, `hybrid27_pid1_active` is `1` unconditionally. Running `lhookctl disable` (`session_on = 0`) or passing `DISABLE_TWEAKS=1` still inserts `/usr/lib/l8hybrid27.dylib` into every non-denied, non-blacklisted App Store app.
- When `inject == 0 && add_hybrid27 == 1`, `make_child_env_opts()` (`lhook.c:815-820`) sets `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` **without** `/usr/lib/lhook`. Because `l8hybrid27.c` has no constructor calling `unsetenv("DYLD_INSERT_LIBRARIES")`, `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` leaks intact to `main()` and child processes.

### 2.5 Overbroad `l8files.plist` filter injects `l8files.dylib` into third-party apps

`device/filesfix/l8files.plist:15-24` uses `<key>Mode</key><string>Any</string>` with broad framework bundle identifiers:
- `com.apple.FileProvider`
- `com.apple.CloudDocs`
- `com.apple.DocumentManagerCore`
- `com.apple.BrowserEngineKit`
- `com.apple.CloudKitDaemon`

Any third-party app that links one of those Apple frameworks (confirmed live in `Discord-2026-12-19-150427.ips` and `Measure-2026-12-19-180522.ips`) gets `<jbroot>/usr/lib/TweakInject/l8files.dylib` mapped into its address space — even when `.liter8-files` is disarmed (renamed `.liter8-files.pre-provision`). Additionally, `device/filesfix/l8files.m:287-292` matches via `objc_getClass("FPItem")`, `"BRContainer"`, `"DOCDownloadImportManager"`, or `"BEDownloadMonitor"` without restricting to `com.apple.*` bundle identifiers or executable paths.

### 2.6 `l8roothidehooks` hiding is inactive while blacklist is empty

- **Verified working in `SpringBoard` on `24B156`:** `<jbroot>/var/mobile/Library/SplashBoard/Snapshots/` contains `com.roothide.manager`, `org.coolstar.SileoStore`, `wiki.qaq.iGhostVT`, and `wiki.qaq.irisin`, while `/private/var/mobile/Library/SplashBoard/Snapshots/` contains only `com.apple.*` (`Preferences`, `Spotlight`, `camera`, `mobileslideshow`).
- **Inactive for all App Store apps:** Every hiding hook in `device/roothidehooks/l8roothidehooks.m` (`l8_sb_openApplication`, `l8_lsd_canOpenURL`, `l8_lsd_openApplicationWithIdentifier`, `l8_lsd_openURLFileHandle`, `l8_lsd_openURLOptions`) checks `l8_rh_pid_is_blacklisted(caller, jbroot)`. With `file_entries=0` and `plist=absent`, apps freely query `sileo://`, `irisin://`, `ighostvt://`, `roothide://`, etc. (Both `irisin` and `ighostvt` were confirmed in their `<jbroot>/Applications/*.app/Info.plist` files; `l8_rh_is_sensitive_app_id()` and `l8_rh_is_known_jb_scheme()` already include all 5 installed jbroot apps and their schemes.)
- **Unverified on live `24B156`:** Whether all 6 `lsd` hook selectors (`_LSURLOverride initWithOriginalURL:`, `_LSCanOpenURLManager getIsURL:...`, `canOpenURL:...`, `_LSDOpenClient openApplicationWithIdentifier:...`, `openURL:...`) matched `24B156` method type encodings in `lsd`. (Smallest discriminating test: inspect `os_log` for `l8roothidehooks: lsd hooks installed ...` or blacklist a test app and verify `canOpenURL:` for `sileo://`/`irisin://` returns `NO`.)

### 2.7 World-readable System-volume files, `/private/var/tmp` leftovers, and secondary `lhook.deny` drift

- World-readable System artifacts observed via `/bin/ls -la`:
  - `/usr/lib/.liter8-hybrid27-pid1` (`0644`), `/usr/lib/.liter8-hybrid27-trace` (`0644`), `/usr/lib/.liter8-hybrid27-donor.state` (`0644`, 21,238 B) — contrast with `.liter8-{fdr-sik-bypass,keychain,remotepairing-fallback,trustd,usermanager}`, which are properly `0600`.
  - `/usr/lib/{lhook,systemhook.dylib,l8hybrid27.dylib,l8coreauth.dylib,l8fdr.dylib,l8keychain.dylib,l8pair.dylib,l8remotepairing.dylib,l8trustd.dylib,l8usermanager.dylib}` (`0755`, plus `.orig` backups for `l8coreauth`, `l8pair`, `l8remotepairing`).
- World-readable `/private/var/tmp/` artifacts:
  - `/private/var/tmp/lhook.log` (`0644`, 17× `[lhook] loaded into pid 1`).
  - `/private/var/tmp/r5_prod_probe` (`0755`), `/private/var/tmp/l8usermanager.plist.bak` (`0644`).
- Secondary `lhook.deny` drift: live `<jbroot>/etc/lhook.deny` (461 B, pre-dating Irisin) omits `irisind`, `irisin-install`, and `irisin-cli`, and `lhook.c:540` bypasses `kDefaultDeny` completely whenever `etc/lhook.deny` exists.
- Secondary fail-open edge case in `device/launchdhook/lhook_blacklist.h:1613-1616`: if `lhook_read_bundle_id()` fails on a containerized `<UUID>/*.app` (malformed or >256 KB `Info.plist`), `lhook_is_blacklisted()` returns `0` (injects instead of failing closed).

---

## 3. Proposed Architectural Fix (Zero App-Specific Hacks)

### Layer 1 — Default-deny (whitelist mode) for containerized third-party apps in RootHide mode
- Seed `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist` with `settings.whitelistMode = true` on fresh RootHide provisioning/finalization (preserving any existing `RootHideConfig.plist` verbatim so user choices and `RootHideManagerApp` edits survive re-provision).
- Effect (reusing existing `lhook_blacklist.h:1482-1500` logic):
  - Apple apps/daemons (`com.apple.*`): unchanged.
  - Builtin jailbreak apps (`Sileo`, `RootHide`, `Patcher`, `Zebra`, `TrollStore`, `TrollStoreLite`, `irisin`, `iGhostVT`): unchanged.
  - All third-party App Store apps (`/private/var/containers/Bundle/Application/<UUID>/*.app` and `PlugIns/*.appex`): **stock launch by default** — zero `lhook`, zero `systemhook.dylib`, zero `l8hybrid27.dylib`, zero `roothideinit.dylib`, zero `libinjector.dylib`, zero `libroothide.dylib`, zero `l8files.dylib`, zero `.jbroot` Seatbelt tokens, zero `DYLD_INSERT_LIBRARIES`, and `l8roothidehooks` automatically hides jailbreak apps and URL schemes from them.
  - Users wanting tweaks in a specific App Store app explicitly opt it in via `fw roothide blacklist remove <bundleID>` (which writes `appconfig.<bundleID> = false` when `RootHideConfig.plist` exists; `lhookctl.c:591-641`) or RootHide Manager.
- Fix `lhook_blacklist.h:1613-1616` so that when `whitelistMode` is enabled and `lhook_read_bundle_id()` fails on a containerized `<UUID>/*.app`, `lhook_is_blacklisted()` **fails closed** (`return 1`, do not inject) rather than injecting blindly. (Check TrollStore removable apps remain exempted by checking sibling `_TrollStore` / `_TrollStoreLite` marker if needed, or keeping `allow` explicit.)

### Layer 2 — Narrow `systemhook.dylib`, `l8hybrid27.dylib`, and `l8files.dylib` scoping (benefits allowed apps & non-RootHide too)
1. **`systemhook.dylib` (`device/launchdhook/lhook.c:813`):** Insert `kIcons` only when the spawned executable basename is `"iconservicesagent"` (covers both direct launchd spawns and `xpcproxy` execs; verify in host test and live restart of `iconservicesagent`). Eliminates `/usr/lib/systemhook.dylib` from every other process.
2. **`l8hybrid27.dylib` (`device/launchdhook/lhook.c:1041-1058, 815-820` + `device/hybrid27fix/l8hybrid27.c`):**
   - Never inject `l8hybrid27.dylib` into containerized third-party App Store apps (`/private/var/containers/Bundle/Application/<UUID>/...`) — restrict `add_hybrid27` to system processes (or non-containerized executables, and keep `backboardd` / `audiomxd` / core system daemons covered even when `session_on == 0`). Note: `lhook` inside PID 1 already handles `hw.jetsam_properties_product_type` and `hw.mempath` directly.
   - Respect `DISABLE_TWEAKS=1` for non-boot-critical processes.
   - Add a minimal constructor in `device/hybrid27fix/l8hybrid27.c` that strips `/usr/lib/l8hybrid27.dylib` from `DYLD_INSERT_LIBRARIES` (preserving any unrelated entries) when loaded solo without `lhook`, preventing `environ` leakage when `inject == 0 && add_hybrid27 == 1`.
   - *(Coordinate with `haptics-vibration` and `ui-compositor-flicker` / `thumbnails-iosurface-img` before tightening `add_hybrid27` further to an explicit daemon allowlist, in case Round 6 discovers another system daemon calling `SwapEnd` or `AHSFirmwareReadyNotifier`.)*
3. **`l8files.plist` / `l8files.m` (`device/filesfix/`):** Remove broad framework `Bundles` entries (`com.apple.FileProvider`, `com.apple.CloudDocs`, `com.apple.DocumentManagerCore`, `com.apple.BrowserEngineKit`, `com.apple.CloudKitDaemon`) or restrict the framework fallback in `l8files.m:287-292` to `com.apple.*` bundle identifiers (and confirm in `Files.app` / `MobileSafari` / `SaveToFiles`). Ideally remove those 5 framework bundle IDs from `l8files.plist` and enumerate Apple callers explicitly so third-party apps never `dlopen()` `l8files.dylib` at all.
4. **Optional hardening for `etc/lhook.deny`:** Merge `irisind`, `irisin-install`, `irisin-cli` into existing `<jbroot>/etc/lhook.deny` during `fw finalize` / `fw hybrid-provision` (matching `device/launchdhook/install-sshrd.sh:91`).

### Layer 3 — Tighten marker/log permissions and document residual System-volume surface
- Set `/usr/lib/.liter8-hybrid27-pid1`, `.liter8-hybrid27-trace`, and `.liter8-hybrid27-donor.state` to `0600` (check whether non-root `l8hybrid27` consumers ever read `.liter8-hybrid27-pid1`: if `l8hybrid27.dylib` is scoped to root/system daemons such as `backboardd`/`audiomxd`, check `audiomxd`'s UID — `mobile`/`_audio` — before tightening `.liter8-hybrid27-pid1`, whereas `.liter8-hybrid27-trace` and `.liter8-hybrid27-donor.state` are root-only and can immediately be `0600`!). Disable `.liter8-hybrid27-trace` when not actively debugging.
- Set `/private/var/tmp/lhook.log` mode to `0600` (`lhook.c:597`, PID 1 log only — keep debug-mode `TMPDIR/lhook.log` `0644` or user-owned) and clean up one-off probe leftovers (`/private/var/tmp/r5_prod_probe`, `/private/var/tmp/l8usermanager.plist.bak`).
- **Residual surface (explicitly acknowledged, do not hack in kernel):** System-volume `0755` binaries under `/usr/lib/` (`lhook`, `systemhook.dylib`, `l8*.dylib`, `.orig` backups) remain stat-able if a sandboxed process explicitly probes those fixed paths. Removing stale `.orig` backups reduces unnecessary names.

---

## 4. Exact Files to Touch (Phase 2 Proposal)

| File | Proposed change |
| --- | --- |
| `device/launchdhook/lhook.c` | Scope `kIcons` to `iconservicesagent`; exclude `<UUID>/*.app` from `add_hybrid27` (and honor `DISABLE_TWEAKS=1` for non-boot-critical targets); PID 1 `lhook.log` mode `0600` |
| `device/launchdhook/lhook_blacklist.h` | Fail closed (`return 1`) in `lhook_is_blacklisted()` when `whitelistMode` is active and `lhook_read_bundle_id()` fails on a containerized `<UUID>/*.app` |
| `device/hybrid27fix/l8hybrid27.c` | Add minimal pure-C constructor scrubbing `/usr/lib/l8hybrid27.dylib` from `DYLD_INSERT_LIBRARIES` when loaded solo (no `lhook`), preserving unrelated entries |
| `device/filesfix/l8files.plist` | Replace broad framework `Bundles` entries (`FileProvider`, `CloudDocs`, `DocumentManagerCore`, `BrowserEngineKit`, `CloudKitDaemon`) with explicit Apple target scope so third-party apps never map `l8files.dylib` |
| `device/filesfix/l8files.m` | Restrict framework-class fallback (`lines 287-292`) to `com.apple.*` bundle identifiers as defense in depth |
| `device/install_bootstrap.sh` / `device/finalize.sh` | Seed `RootHideConfig.plist` with `whitelistMode = true` in RootHide mode when absent (never overwriting an existing config); merge `irisind`/`irisin-install`/`irisin-cli` into existing `etc/lhook.deny`; drop `.orig` backups from `/usr/lib/` |
| `device/sshrd_hybrid_transplant.sh` (or hybrid provisioning script) | Set `0600` on `/usr/lib/.liter8-hybrid27-trace` and `.liter8-hybrid27-donor.state` (verify UIDs for `.liter8-hybrid27-pid1` first); disarm `.liter8-hybrid27-trace` on non-debug boots |
| `Tests/lhook-roothide-tests.py`, `Tests/l8hybrid27-tests.py` | Negative/regression tests for: `kIcons` omitted for non-`iconservicesagent`; `add_hybrid27` omitted for `<UUID>/*.app` and scrubbed when solo; `whitelistMode` fail-closed on unreadable `Info.plist`; `lhookctl disable` / `DISABLE_TWEAKS=1` |

---

## 5. Immediate Non-Destructive Discriminating Verification (before Phase 2 edits)

On the live device (operator-approved, reversible):
1. `fw roothide blacklist mode whitelist` (writes `RootHideConfig.plist` with `settings.whitelistMode = true` — check `lhookctl status` and `lhookctl blacklist check CapCut.app`).
2. Verify `l8roothidehooks` `lsd` hook registration in `lsd` (`os_log`) and relaunch CapCut cleanly (note: already-running CapCut keeps loaded images until terminated).
3. To verify `l8files`, `systemhook.dylib`, and `l8hybrid27.dylib` scoping separately after Phase 2 builds: re-launch a crash-probe or inspect `usedImages` of an allowed app vs `iconservicesagent`, `backboardd`, and `audiomxd` (`hapticd`).

## 6. Cross-Dependencies & Risks to Check in Phase 2

- **`haptics-vibration`:** Keep `audiomxd` in `add_hybrid27` scope (`AHSFirmwareReadyNotifier`). Check `audiomxd` UID before tightening `/usr/lib/.liter8-hybrid27-pid1` permissions!
- **`ui-compositor-flicker` / `thumbnails-iosurface-img`:** Keep `backboardd` (and any confirmed `_kern_SwapEnd` caller) in `add_hybrid27` scope.
- **`passcode-sep-mkb`:** `SpringBoard`, `Preferences`, `coreauthd` are all `com.apple.*` / system executables, so `whitelistMode = true` leaves them 100% unaffected.
- **Rootless mode (`/var/jb`):** Keep `whitelistMode` seeding strictly RootHide-only (`--jb-mode roothide`) so existing rootless behavior does not silently change.
- **Third-party tweaks in App Store apps:** `whitelistMode = true` changes fresh RootHide defaults from opt-out to opt-in for third-party App Store apps; document this clearly in `docs/ROOTHIDE_MODE.md` and note that `fw roothide blacklist mode blacklist` restores opt-out immediately.
- **Evidence level:** Live `.ips` `usedImages` for `Discord`/`Measure`/`Preferences`, live `lhookctl` / `SplashBoard` / `/usr/lib` / `TweakInject` inspection, and source-level verification are **observed**. Direct `CapCut.app` `usedImages`, `lsd` hook encoding match on `24B156`, and post-change `CapCut` runtime behavior remain **unverified**.
