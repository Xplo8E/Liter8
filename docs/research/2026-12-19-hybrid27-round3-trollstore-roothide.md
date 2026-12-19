# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 — Round 3 Track 4: TrollStore Lite, RootHide & Persona List

**Date:** 2026-12-19
**Target:** iPhone XS Max (`iPhone11,6` / `d331pap`), `24B156` userland + Cryptex DSC on `22H390` kernel (`jbroot`: `/private/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0`, RootHide mode)
**Owner:** Track 4 (`trollstore-roothide`)
**Device changes made:** None (read-only live inspection; rebuilt binaries were **not** deployed to the device).

---

## Executive Summary

| Area / App | Status | Evidence Level | Finding |
| --- | --- | --- | --- |
| **TrollStore Lite** (`com.opa334.TrollStoreLite`, `2.1.1-2`) | **Blocked (cross-track: Track 2)** | Live stackshot + disassembly | Does **not** crash and is **not** blocked by AMFI, RootHide, `l8roothidehooks`, or `lhook`. Both `2026-12-19` logs are `0x8badf00d` 20.00s `process-launch` watchdogs (`0.144s`–`0.145s` app CPU) waiting on `CommCenter[106]` inside `_chineseWifiFixup` → `_CTServerConnectionSetCellularUsagePolicy` (same `CommCenter[106] tid 2146` spinlock deadlock as `Preferences`). |
| **Sileo** (`org.coolstar.SileoStore`, `2.5.1-14`, held) | **Running** | Live `ps` + stackshot | Running cleanly on `24B156` (PID `621`, `3.408s` CPU in `TSL-112623.ips`). `.jbroot -> ../../.jbroot` intact. |
| **Discord** (`com.hammerandchisel.discord`, TrollStoreLite-installed) | **Running** | Live `ps` + bundle listing | Running cleanly (PID `753`); `_TrollStoreLite` sibling marker present in `4B01D5FB-29D9-4CAD-8E9E-BE5F31E3B7A9`. |
| **Google One** (`prod.app`, `70D640AF-DBAD-4CC1-815A-568E01A51EA5`) | **Running** | Live `ps` + stackshot | Running cleanly (PID `494`, `0.015s` CPU). |
| **TikTok** (`TikTok.app`, `2D41EAA9-FCBD-4322-BF92-FE1DCB77205C`) | **Running** | Live `ps` | Running cleanly (PID `751`). |
| **3uTools** (`Runner.app`) | **Installed, not running in snapshot** | Bundle listing | Present in bundle container listing; not running at `ps aux` capture time (PID `501` was `BackgroundShortcutRunner.xpc`). Interactive launch **unverified**. |
| **RootHide** (`com.roothide.manager`, `1.4.0`, held) | **Installed, interactive UI unverified** | Live bundle + `.jbroot` link | Binary (`361136` B) and `.jbroot -> ../../.jbroot` intact; not running in `ps` snapshot. |
| **iGhostVT** (`wiki.qaq.iGhostVT`, `1.7.3-464`, scheme `ighostvt`) | **Installed; hiding/rerandomize fixed locally** | Live bundle + `Info.plist` + host/SDK tests | Binary (`13557104` B) and `.jbroot -> ../../.jbroot` intact; not running in `ps` snapshot. Omitted from `l8roothidehooks.m` hiding lists, `l8roothide.c` rerandomize `kApps[]`, and shared `lhook_blacklist.h` exemption list. First two fixed in this track; shared diff provided below. |
| **Irisin** (`wiki.qaq.irisin`) | **Not installed on live device** | Live `dpkg` + `JB/Applications` | Not present on this device; working-tree fixes in `l8roothidehooks.m` and `l8roothide.c` remain intact and pass host/SDK tests. |
| **`installd` `UserManager returned an empty persona list` (`NSPOSIXErrorDomain:2`)** | **Root-caused (shared/kernel + provisioning)** | Live `usermanagerd.log.0` + keybags + `verify.usermanagerd` disasm | `persona.kb` and `l8usermanager.dylib` loaded personas `99`, `199`, `1000` cleanly. `NSPOSIXErrorDomain:2` (`ENOENT`) happens because callers (`installd[365]`, `runningboardd[35]`, `searchd`) have **no kernel persona** (`4294967295` / `-1`), so `kpersona_pidinfo` returns `ESRCH` (`3`), `0x1000032c0` returns `userUUID = nil`, and `0x100005104` emits `ENOENT` (`2`). Prior note also shows `24B156` `launchd` polling unallocated types `4`/`6`. Fallback `$JB/.liter8-persona.pre-provision` is disarmed. |

---

## 1. TrollStore Lite Black Screen — Root Cause (Cross-Track with Track 2)

### 1.1 Live Watchdog Evidence (`bug_type: 509`, Not a Crash)
Both `2026-12-19` logs for `TrollStoreLite` are `0x8badf00d` (`2343432205`, namespace `<0xA>`) **20.00-second `process-launch` watchdog transgressions** on `iPhone OS 27.2.1 (24B156)`:

- **`TrollStoreLite-2026-12-19-112537.ips`** (incident `E795D17F-A119-482A-8578-1601C2ADFB03`, PID `616`):
  - `process-launch watchdog transgression: app<com.opa334.TrollStoreLite((null))>:616 exhausted real (wall clock) time allowance of 20.00 seconds`
  - `Elapsed application CPU time (seconds): 0.144, 0% CPU` (`userTimeTask + systemTimeTask = 0.147s`, `csFlags = 0x22002301`, `csTrustLevel = 8`)
  - `waitInfo`: `thread 12115: mach_msg receive on port 0x58fc6d8e08ade8a9 name 0xb03`
  - `turnstileInfo`: `thread 12115: turnstile blocked on task pid 616, hops: 2, priority: 47`
- **`TrollStoreLite-2026-12-19-112623.ips`** (incident `6E3E6308-CA12-455E-B3B1-7CCC431930EE`, PID `648`):
  - `process-launch watchdog transgression: app<com.opa334.TrollStoreLite((null))>:648 exhausted real (wall clock) time allowance of 20.00 seconds`
  - `Elapsed application CPU time (seconds): 0.145, 0% CPU` (`csFlags = 0x22002301`, `csTrustLevel = 8`)
  - `waitInfo`: `thread 14964: mach_msg receive on port 0x212237045bd27bc3 name 0xa03`
  - `turnstileInfo`: `thread 14964: turnstile blocked on task pid 648, hops: 2, priority: 47`

Binary signing and RootHide linkage are healthy (`188832` B, `.jbroot -> ../../.jbroot` intact). No AMFI, `lhook`, or `l8roothidehooks` failure occurred; `TrollStoreLite` reached `_main` and blocked synchronously before `UIApplicationMain`.

### 1.2 Exact Disassembly & Deadlock Chain
From `llvm-objdump` on the pulled live `TrollStoreLite` binary (`188832` B):
- `_main` (`0x1000114f4`) invokes `bl 0x1000127f4 <_chineseWifiFixup>` at `0x100011514`, **before** calling `_UIApplicationMain` (`0x100011544`).
- `_chineseWifiFixup` (`0x1000127f4`) calls `0x100014980` (`__CTServerConnectionCreate`) at `0x100012818` and then `0x10001498c` (`__CTServerConnectionSetCellularUsagePolicy`) at `0x100012858`.

Both main-thread stackshots (`tid 12115` in PID `616`, `tid 14964` in PID `648`) share the identical frame sequence:
- `TrollStoreLite+0x1285c` (`75868`, right after `0x100012858`) in `img[148]` (`TSL-112537`) / `img[237]` (`TSL-112623`, UUID `cf871093-c1b9-324a-a480-5cc09e31f9f7`)
- → `CoreTelephony` (`+0x1c306c` → `+0x2dc4` → `+0x2f48`, offsets `515940460`, `514104772`, `514105160` in DSC `img[14]` base `0x180000000`)
- → `libxpc.dylib` (`5978848`, `xpc_connection_send_message_with_reply_sync`)
- → `libdispatch.dylib` (`792624360`, `792623260`)
- → `libsystem_kernel.dylib` (`3166470260`, `3166470696`, `3166457044`, `mach_msg2_trap`)

*(Note: exact symbol names for `CoreTelephony` / `libxpc` / `libdispatch` / `libsystem_kernel` frames were resolved from the local `24B156` DSC during the earlier inspection pass; raw numeric DSC offsets above are verbatim from the saved `.ips` JSON.)*

### 1.3 Shared `CommCenter[106]` Deadlock with `Preferences`
In **all three** `2026-12-19` watchdog stackshots:
- **`TrollStoreLite-2026-12-19-112537.ips`:**
  - `CommCenter[106]` `waitInfo`: `thread 2146: spinlock 0xcb0f2a974`, `thread 3551: mach_msg receive on port 0x346d92e9912df8c1 name 0x1530b`
  - `CommCenter[106]` `turnstileInfo`: `thread 2146: turnstile has unknown inheritor`, `thread 3551: blocked on 5104, hops: 2, priority: 37`
  - `locationd[392]` `turnstileInfo`: `thread 5104: blocked on 5090, hops: 1, priority: 37` (`5090`: `turnstile has unknown inheritor`); `thread 5100: blocked on 3297, hops: 3, priority: 31`
  - `identityservicesd[65]` `turnstileInfo`: `thread 3297: blocked on 1345, hops: 1, priority: 47`; `thread 1345: blocked on 1408, hops: 3, priority: 47 (com.apple.passd.payment)`
  - `passd[91]` `turnstileInfo`: `thread 1408: turnstile has unknown inheritor`
- **`TrollStoreLite-2026-12-19-112623.ips`:** identical `CommCenter[106]` `tid 2146: spinlock 0xcb0f2a974` (`turnstile has unknown inheritor`) and `tid 3551: blocked on 5104, hops: 2, priority: 37`.
- **`Preferences-2026-12-19-112839.ips`** (PID `678`, `10.00s` `scene-update` watchdog `0x8badf00d`, `0.307s` app CPU):
  - `Preferences[678]` `tid 17328` blocks on the exact same `libxpc` → `libdispatch` → `libsystem_kernel` frames (`mach_msg receive on port 0x7755cf4570b8f061 name 0x907`, `turnstile blocked on task pid 678, hops: 2, priority: 47`); `tid 17335` blocks on `identityservicesd` (`blocked on 4229, hops: 4, priority: 37 (com.apple.identityservicesd.nsxpc)`).
  - `CommCenter[106]` still shows `thread 2146: spinlock 0xcb0f2a974` (`turnstile has unknown inheritor`).

**Recommendation:** Do **not** patch `TrollStoreLite` to bypass `_chineseWifiFixup`. Fixing the `CommCenter[106]` deadlock (Track 2 scope, board #11) fixes both `TrollStoreLite` and `Preferences`.

---

## 2. `installd` `UserManager returned an empty persona list` (`NSPOSIXErrorDomain:2`)

### 2.1 `persona.kb`, `usersession.kb`, and `l8usermanager.dylib` Are Working
- Live `persona.kb` (`1037` B, decoded from `device_part3.txt`): `UsePersonaManifestVersion=1`, `UsePersonaGenerationID=2`, containing:
  - `E9E7C2D1-650D-4BCE-8EB2-294D3638820E` → `UserPersonaID=1000`, `UserPersonaType=0` (`Personal`), `5D467AC3-A1A9-446E-887A-C52C104384B1`
  - `FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF` → `UserPersonaID=99`, `UserPersonaType=3` (`System`, `8BC626F9-E99E-4E7E-A05C-6A0D47C4BDA1`) and `UserPersonaID=199`, `UserPersonaType=5` (`Default`, `95ABD3B4-1201-40A7-BEF7-FCB6179AC4C5`)
- Live `usersession.kb` (`1058` B): `NUMENT=1`, `MKBUserSessionID=501`, `MKBUserSessionUUID=E9E7C2D1-650D-4BCE-8EB2-294D3638820E`, `MKBUserSessionShortName=mobile`, `MKBUserSessionLibinfoHomeDir=/var/mobile`.
- Live `/usr/libexec/usermanagerd` (`1006080` B, `Dec 18 16:31`) was spawned cleanly with `lhook` denylist protection (`h27-spawn.log`: `xpcproxy(com.apple.mobile.usermanagerd) inj=0 h27=1 d=0`, PID `113`).
- Live `/usr/lib/l8usermanager.dylib` (`204192` B, `Dec 18 16:31`) is installed and active.
- Live `usermanagerd.log.0` (current boot window `>= 2026-12-19 04:22:00`, `585` lines through `04:37:36.857015Z`) confirms:
  - `04:22:37.929993Z [113] Loaded persona manifest version: 1, generation: 2, 2 user(s)`
  - `04:22:37.930232Z..930448Z [113] Adding 99 / 199 / 1000 entry to persona Table`
  - `04:22:37.931488Z [113] Published generation value: 2`

### 2.2 Exact `NSPOSIXErrorDomain:2` (`ENOENT`) Failure Path
In the same `>= 2026-12-19 04:22:00` boot window of `usermanagerd.log.0`:
- `239x` `Failed to look up persona for pid N: ...` — including `pid 35` (`runningboardd`) at `04:22:37.935574Z` and `pid 365` (`installd`) twice:
  - `2026-12-19 04:22:59.809948Z [113] Failed to look up persona for pid 365: Error Domain=NSPOSIXErrorDomain Code=3 "No such process"`
  - `2026-12-19 04:22:59.934533Z [113] Failed to look up persona for pid 365: Error Domain=NSPOSIXErrorDomain Code=3 "No such process"`
- `4x` `Failed to retrieve info for kernel persona ID 4294967295: kpersona_info(4294967295) failed: [3: No such process]` (`4294967295` = `-1`, meaning callers lack an assigned kernel persona).
- `1x` `NO PERSONAL PERSONA found` for `com.apple.searchd.personaobserver` (`04:22:39.995381Z..997889Z`).
- `3x` `FAILED to get userKeybagOpaqueData with error :2` alongside `6x` `Error: USESSION_SET_UID was set but no UserSessionID was given!`
- `281x` `In UMSyncServer: fetchPersona entitlement failure:N` — **separate pre-existing noise** also observed on `22H390` (`9x` in `2026-12-18 05:45:*`, e.g., `2026-12-18 05:45:23.445862Z [86409]`).

Disassembly of `device/payload/.work/verify.usermanagerd` (`24B156`, `1006080` B):
- `0x100004f5c` (`fetchPersonaListforPid`) calls `0x1000032c0`, which returns `userUUID = nil` when `kpersona_pidinfo` fails with `ESRCH` (`3`).
- `0x10000506c` (`bl 0x1000052e8`) reaches `0x100005104` with `userUUID = nil`; lookup against `userPersonas` misses, `0x1000051b4` (`b.ne 0x10000528c`) falls into the empty-list error block, and `0x100005248` executes `mov w8, #0x2` (`NSPOSIXErrorDomain` code `2`, `ENOENT`).
- `registerUserPersonaObserverForPID` (`0x100057424`, `0x100057454: bl 0x100004a54`) hits the same `nil` `userUUID` path, producing `NO PERSONAL PERSONA found` for `searchd`.

This aligns with the prior `launchd.log` observation in `docs/research/2026-12-19-hybrid27-usability-audit.md:201` (`4,161x` `kpersona_find_by_type() failed with ret -1 errno 3` for `PERSONA_SYSTEM` type `4` and `PERSONA_SYSTEM_PROXY` type `6`).

### 2.3 Secondary Factors & Open Kernel Question
- **Disarmed fallback:** `$JB/.liter8-persona.pre-provision` is disarmed, so `l8persona.dylib` does not compensate in `installd`/`appstored`.
- **Stale dead payload:** `$JB/usr/lib/TweakInject/l8usermanager.plist` (Mode 2 ElleKit filter targeting `usermanagerd`) is still present on device alongside `l8usermanager.dylib` in `/usr/lib/`. It is currently harmless only because `usermanagerd` is denied injection (`inj=0` in `h27-spawn.log`). Recommend removing the stale `TweakInject/l8usermanager.{dylib,plist}` pair during provisioning cleanup.
- **Unverified on `22H390` kernel:** Whether the `22H390` kernel accepts `PERSONA_SYSTEM_PROXY` (`type=6`) in addition to `PERSONA_SYSTEM` (`type=4`) was **not** disassembled in this pass. Do **not** assume type `6` is accepted without verifying `persona_find_by_type` / persona allocation bounds in the `22H390` kernelcache first.

---

## 3. Track 4 Fixes Applied (Local Working Tree Only — Not Deployed)

Live `iGhostVT.app/Info.plist` confirmed `CFBundleIdentifier = wiki.qaq.iGhostVT` (`1.7.3` / build `464`) and URL scheme `ighostvt`.

### 3.1 Owned Files Modified
1. **`device/roothidehooks/l8roothidehooks.m`**
   - Added `"wiki.qaq.iGhostVT"` to `l8_rh_is_sensitive_app_id()`.
   - Added `"ighostvt"` to `l8_rh_is_known_jb_scheme()`.
   - Added host self-tests in `main()`:
     - Blacklisted PID: SpringBoard hides `wiki.qaq.iGhostVT`.
     - Blacklisted PID: `lsd` `canOpenURL:` blocks `ighostvt://open`.
     - Blacklisted PID: `_LSDOpenClient` `openApplicationWithIdentifier:` blocks `wiki.qaq.iGhostVT`.
     - Non-blacklisted PID: `lsd` `canOpenURL:` allows `ighostvt://open`.
2. **`device/roothide/l8roothide.c`**
   - Added `"Applications/TrollStoreLite.app"` and `"Applications/iGhostVT.app"` to `kApps[]` in `cmd_rerandomize()` so `uicache -p` re-registers both apps after a `.jbroot-*` rename instead of leaving LaunchServices pointing at the old `.jbroot-<OLD>` path.
3. **`device/roothide/build.sh`**
   - Extended host test step 7 to create `Applications/TrollStoreLite.app` and `Applications/iGhostVT.app` and assert `uicache:-p <new_jbroot>/Applications/TrollStoreLite.app` and `uicache:-p <new_jbroot>/Applications/iGhostVT.app` run during `rerandomize`.

*(Already present in the uncommitted Round 1+2 working tree and preserved intact: `wiki.qaq.irisin` / `irisin` in `l8roothidehooks.m`, `oneway void` `Vv@:@@@@@?` encoding support in `l8roothidehooks.m`, `wiki.qaq.irisin` / `wiki.qaq.iGhostVT` / `com.opa334.TrollStoreLite` in `kVarCleanRules` and `Applications/irisin.app` + `irisin-install` re-bootstrap in `l8roothide.c`.)*

### 3.2 Shared-File Minimal Diff Needed (Not Edited by Track 4)
**`device/launchdhook/lhook_blacklist.h`** (`lhook_is_builtin_exempt_bundle_id()`, lines `107-115`) omits `"wiki.qaq.iGhostVT"`, so RootHide whitelist mode could auto-blacklist `iGhostVT`:

```diff
--- a/device/launchdhook/lhook_blacklist.h
+++ b/device/launchdhook/lhook_blacklist.h
@@ -112,6 +112,7 @@ static inline int lhook_is_builtin_exempt_bundle_id(const char *bundle_id) {
         "com.opa334.TrollStore",
         "com.opa334.TrollStoreLite",
         "wiki.qaq.irisin",
+        "wiki.qaq.iGhostVT",
     };
     for (size_t i = 0; i < sizeof(k_exempt) / sizeof(k_exempt[0]); i++) {
```

---

## 4. Verification Results

All commands run locally on macOS (exit codes read directly, never piped through `tail`):

| Command | Exit | Result |
| --- | --- | --- |
| `sh device/roothidehooks/build.sh` | `0` | All 39 host self-tests passed (`PASS: all l8roothidehooks host self-tests passed`); rebuilt `device/roothidehooks/l8roothidehooks.dylib` (`arm64 arm64e`, `238448` B, SHA-256 `a655b787c7ef5a90911e043b0248dc95dc49e7a6d4159046b61abe3c5ae0bbed`). Ad-hoc signature, zero entitlements, zero `__interpose`, no forbidden framework links. |
| `sh device/roothide/build.sh` | `0` | All host self-tests passed including `TrollStoreLite.app` and `iGhostVT.app` `uicache -p` assertions (`PASS: all l8roothide host self-tests passed`); rebuilt `device/roothide/l8roothide` (`arm64 arm64e`, `203632` B, SHA-256 `f3a598eb126a44103fcfada6f99af733ca0a047ed0716069c00d0f3e372237b5`). |
| `python3 Tests/lhook-roothide-tests.py` | `0` | `PASS: all lhook RootHide tests and iPhoneOS SDK checks passed`. |

---

## 5. Unverified on Hardware & Smallest Discriminating Tests

1. **TrollStore Lite launch post-Track-2 fix:** Once `CommCenter[106]` no longer deadlocks on `tid 2146`, launch `TrollStoreLite` and confirm it passes `_chineseWifiFixup` and enters `UIApplicationMain` (and installs/refreshes a test IPA without watchdog `0x8badf00d`).
2. **RootHide, iGhostVT, and 3uTools interactive launch:** Not running during the read-only snapshot; launch each interactively after the `CommCenter[106]` fix and check for `24B156` `.ips` logs.
3. **Irisin (`wiki.qaq.irisin`):** Not installed on this live device; full install + launch + daemon bootstrap remains unverified here.
4. **Updated `l8roothidehooks.dylib` & `l8roothide` deployment:** Built and host/SDK-tested locally, **not** deployed to the phone. After deployment, test (a) blacklisted app hiding of `wiki.qaq.iGhostVT` and `ighostvt://`, and (b) `l8roothide rerandomize` re-registering `TrollStoreLite.app` and `iGhostVT.app`.
5. **Kernel persona types `4` / `6`:** Disassemble `22H390` `persona_find_by_type` / persona allocation to confirm max supported `persona_type` before allocating `PERSONA_SYSTEM` (`4`) or `PERSONA_SYSTEM_PROXY` (`6`). Also decide whether `$JB/.liter8-persona.pre-provision` should be re-armed once `usermanagerd` / kernel persona behavior is resolved.
