# Real `type 0` Personal Persona & Safari Downloads Fix — Design Spec

**Date:** 2026-12-18  
**Target Firmware / Hardware:** iOS `18.7.12` (`22H390`, `iPhone11,6` / `d331pap`, `--with-sep`, RootHide) and iOS 27-era Liter8 tethered boots (`iPhone12,1` / `n104ap`).  
**Status:** Design specification updated with live `22H390` `os_log_set_client_type(1, 0)` and RunningBoard ExtensionKit findings, Mode 1 ONLY `l8usermanager.dylib` implementation, and `sshrd_provision.sh` integration.

---

## 1. Problem Statement & Root Causes (Evidence-Backed)

### 1.1 Why No Real `type 0` Personal Persona Exists on Tethered Boots
1. `Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift` sets `/chosen/ephemeral-storage=1` for both `.normal` and `.normalWithSEP` boots (load-bearing to prevent `sks timeout strike` / keybagd / APFS content-protect failures).
2. `/chosen/ephemeral-storage=1` sets `hw.ephemeral_storage = 1`, causing `libsystem_darwin.dylib`'s `_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd")` to return `true`.
3. In `/usr/libexec/usermanagerd` (`22H390`, `arm64e`), `main()` calls `_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd")` (`0x100051414`) and skips daemon initialization (`0x10001b0e0`) when nonzero, starting its XPC listeners (`com.apple.mobile.usermanagerd.xpc`, `com.apple.mobile.keybagd.UserManager.xpc`, `com.apple.system.libinfo.muser`) with `_gUserManager` and `_gPersonaManager` left `nil`.
4. **Critical pre-`main()` trap discovered live on `22H390`:** `usermanagerd` `main()` (`0x1000511a8`) calls `os_log_set_client_type(1, 0)`, which executes `brk #1` (`SIGTRAP`) if **any** `os_log` / `os_log_create` executed during dyld constructors before `main()`. Both `libinjector.dylib` (ElleKit) and `/usr/lib/lhook` log during constructors, so injecting `usermanagerd` via `lhook` / `TweakInject` unconditionally crashes `usermanagerd` before `main()`.
5. Live `/private/var/keybags/usersession.kb` (`1,058`B) already has primary foreground user `uid 501` (`MKBUserSessionUUID = E9E7C2D1-650D-4BCE-8EB2-294D3638820E`, `DEVICECONFIG = 0`), while stock `/private/var/keybags/persona.kb` (`bplist00` `UMDPersonaManifest`, not an AKS keybag) contains only `FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF` (`System` `id=99` type `3`, `Default` `id=199` type `5`) and no `UserPersonaType = 0` (`Personal`) entry for user `501`.
6. Stock XNU `all_personas` holds only `id=99` (`PERSONA_PRIV = 3`, `"sileo"`, allocated by `device/spawnprobe/personaalloc.c` for Sileo root escalation) and no `PERSONA_DEFAULT (5)` (`uid=501`) kernel persona. `usermanagerd`'s daemon init (`0x10001b0e0`) only deserializes `persona.kb` into memory — it never creates a missing `type 0` entry or calls `kpersona_alloc`.

### 1.2 Why Safari Downloads Failed With Synthetic UUIDs & How RunningBoard Resolves Personas
1. On devices not yet re-provisioned with `l8usermanager.dylib` on `/mnt1`, `device/filesfix/l8files.m` synthesizes an in-process Personal persona UUID (`FEEDEEEE-DDDD-CCCC-BBBB-550000000000`, or kernel `PERSONA_DEFAULT` when accessible — note unprivileged `uid=501` `fileproviderd` receives `EPERM` from `kpersona_info`) and `fileproviderd` stamps it onto `com.apple.FileProvider.LocalStorage`.
2. Disassembly of `RunningBoard.framework` (`RBPersonaManager` / `RBLaunchdJobManager`) and live `22H390` probing proved:
   - `-[RBPersonaManager init]` caches `_personasSupported` by querying `UMUserPersonaAttributes` types `3` and `0` over `usermanagerd` XPC. When `usermanagerd` XPC returns `nil`, `_personasSupported == NO`.
   - When `-[RBLaunchdJobManager _createAndSubmitExtensionJob:UUID:error:]` sees a non-nil `[[context identity] personaString]`, `_addPersonaFromExtensionContext:` checks `_personasSupported` first and immediately fails with `NSPOSIXErrorDomain Code=22 ("Unable to launch extension (could not get persona values for overlay)")` — **even if `personaString` is the real XNU kernel `PERSONA_DEFAULT` UUID `5D467AC3-...`**.
   - Conversely, when `[[context identity] personaString]` is `nil` (mirroring `FPDExtensionSession._setUpEXConnectionWithError:`'s `isSharedIPad` branch), `RunningBoard` skips `_addPersonaFromExtensionContext:` cleanly and launches `LocalStorageFileProvider` as `uid=501`, where `l8files`'s `fp_personaSharedDirectory` / `fp_homeDirectory` hooks resolve `<GroupContainers>/.../File Provider Storage`.
3. Once `/mnt1/usr/libexec/usermanagerd` carries `LC_LOAD_WEAK_DYLIB /usr/lib/l8usermanager.dylib`, `usermanagerd` serves `type 0` natively over XPC on boot: `runningboardd` sees `_personasSupported == YES`, and `l8files.dylib` (`gGenuinePresent == true`) stands down into pure stock pass-through.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. Make `/usr/libexec/usermanagerd` itself serve a **real `type 0` Personal persona** (`UMUserPersonaType = 0`, `UserPersonaID = 1000`, `uid = 501`, `gid = 501`) backed by a **real XNU kernel persona** (`PERSONA_INFO_V2`, `persona_type = PERSONA_DEFAULT (5)`, `persona_uid = 501`) and persisted in `/private/var/keybags/persona.kb`.
2. Protect `usermanagerd` from dyld/tweak-loader pre-`main()` `os_log` traps via `lhook` `kDefaultDeny` and deferred logging in `l8usermanager.dylib`.
3. Support pre-`/mnt1`-patch devices cleanly via `l8files.dylib` (`-[_EXHostConfiguration setLaunchPersona:]` fallback inside `fileproviderd` only when `gGenuinePresent == false` and marker-enabled) so Safari Downloads (`DOCDownloadImportManager` / `LocalStorageFileProvider`) succeed without `/mnt1` edits.
4. Preserve strict PPL safety (`__DATA,__interpose` / `method_setImplementation` only, zero `MSHookFunction`, zero `__TEXT` writes, zero hardcoded firmware offsets) and fail-closed markers.
5. Maintain backward compatibility with `personaalloc` (`id=99` for Sileo), `l8persona`, and all auth/SEP/iCloud/keybag shims.

### Non-Goals / Anti-Goals
- Do **NOT** inject `usermanagerd` via `lhook` / `TweakLoader` / `libinjector.dylib` (`os_log_set_client_type(1, 0)` `brk #1` trap).
- Do **NOT** remove `/chosen/ephemeral-storage=1` globally in `DeviceTreePatcher.swift`.
- Do **NOT** force `usermanagerd --init` (`0x100036ef0`), which risks `_reboot_np(0xc00)` on `_AKSGetLastUser` failure.
- Do **NOT** touch kernel persona `99` in `device/spawnprobe/personaalloc.c` (nor allocate dummy `id=1000` there without `persona.kb`).

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A. Remove `/chosen/ephemeral-storage=1` globally** | Flip DT property so stock `usermanagerd` runs | Breaks `keybagd`, `trustd`, `securityd`, `l8localauth`, SEP-less boots | **Rejected** |
| **B. Dual-mode (`LC_LOAD_WEAK_DYLIB` + `TweakInject` Mode 2)** | Inject `l8usermanager.dylib` via `lhook` / `libinjector` with `UMSyncService` hooks | Crashes `usermanagerd` with `SIGTRAP` (`brk #1` in `os_log_set_client_type(1, 0)`) because `lhook` / `libinjector` invoke `os_log` before `main()` | **Rejected** (verified on `22H390`) |
| **C. System-volume Mode 1 ONLY (`LC_LOAD_WEAK_DYLIB`) + `l8files` ExtensionKit fallback** | Weak-load `/usr/lib/l8usermanager.dylib` directly into `/mnt1/usr/libexec/usermanagerd` (with deferred `os_log` + `lhook` `kDefaultDeny`); keep `l8files` for pre-provisioned boots | Cleanest earliest-boot path (fits in `72`B Mach-O header slack without `--reclaim-metadata`), zero crashes, AND `l8files` handles Safari Downloads on pre-`/mnt1`-patch devices | **Selected** |

---

## 4. Detailed Architecture

### 4.1 System-Volume Component: `device/usermanagerfix/l8usermanager.m` (+ `build.sh`, `test_l8usermanager.m`)

#### A. Activation & Safety Gates (Fail-Closed)
1. **Process gate:** `getprogname()` must equal `"usermanagerd"`.
2. **Mode gate:** Inspect `_NSGetArgc()` / `_NSGetArgv()`; remain dormant if any argument is `"--init"` or `"--switch"`.
3. **Marker gate:** Requires root-owned non-symlink non-group/world-writable regular file `/usr/lib/.liter8-usermanager` verified via `lstat()` (`S_ISREG`, `uid == 0`, `(mode & 0022) == 0`).
4. **Deferred `os_log` discipline:** `l8um_constructor` never calls `os_log` / `os_log_create`; all diagnostics buffer into `gDeferredLogBuf` until `l8usermanager_os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd")` runs inside `main()` after `os_log_set_client_type(1, 0)`.

#### B. Core Persona & Kernel Setup (Runs in Constructor)
1. **Read `/private/var/keybags/usersession.kb`:** Parse nested bplist; locate foreground `uid 501` (`MKBUserSessionUUID`, `MKBUserSessionGroupID`, `MKBUserSessionLibinfoHomeDir`). Fail closed if missing or malformed.
2. **Ensure `type 0` Personal entry in `/private/var/keybags/persona.kb`:**
   - Preserve existing buckets (`FFFFFFFF-...` entries `99` and `199`).
   - If `uid 501` lacks `UserPersonaType = 0`, pick lowest unused `UserPersonaID >= 1000` (probing both `persona.kb` and XNU `kpersona_info` so colliding kernel IDs are skipped cleanly), generate an uppercase RFC 4122 UUID, increment `UsePersonaGenerationID`, and write atomically (`fchmod 0600`, `fchown 0:0`, `fsync`, `rename`).
3. **Ensure real XNU kernel persona via `kpersona_alloc` (`PERSONA_INFO_V2`):**
   - Probe via `kpersona_info(persona_id)` (`ESRCH` -> `kpersona_alloc` with `348`-byte `PERSONA_INFO_V2`, `persona_type = 5 PERSONA_DEFAULT`, `persona_uid = 501`, `persona_name = uniqueString`, then verify readback via `kpersona_info`).

#### C. `__DATA,__interpose` on `os_variant_uses_ephemeral_storage`
- Flips `true -> false` **only** when `real == true`, `subsystem == "com.apple.mobile.keybagd"`, all 3 activation gates pass, and constructor setup succeeded. Flushes buffered constructor logs safely inside `main()` and logs once (`ephemeral-storage(com.apple.mobile.keybagd) true -> false (pid %d, persona_id=%u)`).
- `usermanagerd` then executes `0x10001b0e0` natively, loading `persona.kb` into `_gUserManager` & `_gPersonaManager`.

### 4.2 `launchdhook`, `filesfix`, and Provisioning Integration

1. **`device/launchdhook/`:**
   - `"usermanagerd"` added to `kDefaultDeny` in `lhook.c`, `device/launchdhook/lhook.deny`, and `device/launchdhook/install-sshrd.sh` so neither `/usr/lib/lhook` nor `TweakLoader`/`libinjector.dylib` runs pre-`main()` `os_log` inside `usermanagerd`.
2. **`device/fetch_payloads.sh` & `device/sshrd_provision.sh`:**
   - `fetch_payloads.sh` builds `usermanagerfix/ ./build.sh` in the default `usermanager` step and stages `l8usermanager.dylib` (`com.liter8.l8usermanager`, zero entitlements).
   - `sshrd_provision.sh` (`STEPS` includes `usermanager` alongside `truststore`, parameterized via shared `deploy_system_shim_library`, `patch_daemon_weak_dylib`, `create_system_shim_marker`, and `verify_system_weak_load`):
     - Deploys `/mnt1/usr/lib/l8usermanager.dylib` with SHA-256 readback verification.
     - Appends `LC_LOAD_WEAK_DYLIB /usr/lib/l8usermanager.dylib` to `/mnt1/usr/libexec/usermanagerd` via `patch_launchd.py` (fits in `72`B header slack without `--reclaim-metadata`), re-signing with preserved `Identifier` and original entitlements, verified `.orig` backup, and SHA-256 readback.
     - Creates root-owned `0600` `/mnt1/usr/lib/.liter8-usermanager`.
     - `--check` verifies `l8usermanager dylib`, `l8usermanager enable marker`, and `usermanagerd weak load` (`0x80000018`).
   - `device/spawnprobe/personaalloc.c` remains unchanged (`id=99` `PERSONA_PRIV` `"sileo"`).
3. **`device/filesfix/l8files.m` Pre-`/mnt1`-Patch Safari Downloads Fallback:**
   - Resolves XNU `PERSONA_DEFAULT` (`type=5`, `uid=501`) when accessible via `kpersona_find_by_type`/`kpersona_info`, falling back to `FEEDEEEE-DDDD-CCCC-BBBB-550000000000` in unprivileged (`EPERM`) daemons.
   - Inside `fileproviderd` only, when `!gGenuinePresent` and `.liter8-files` marker is enabled, hooks `-[_EXHostConfiguration setLaunchPersona:]` to pass `nil` for fallback UUIDs (preserving genuine non-fallback/Enterprise personas and becoming zero-swizzle pass-through once `/mnt1` `l8usermanager.dylib` provides genuine `type 0`).

---

## 5. Verification Results

### 5.1 Live Hardware Findings (`22H390`, `iPhone11,6`, RootHide, Zero `/mnt1` Changes)
1. `l8usermanager.dylib` constructor (prior live check on `22H390`) populated uid `501` `type 0` Personal (`id=1000`, `uuid=5D467AC3-A1A9-446E-887A-C52C104384B1`) in `/private/var/keybags/persona.kb` and allocated real XNU kernel persona `id=1000` (`type=5` `PERSONA_DEFAULT`, `uid=501`), passing `os_log_set_client_type(1, 0)` with deferred `os_log`.
2. Updated `l8files.dylib` alone (with `_EXHostConfiguration.setLaunchPersona:` omitting fallback launchPersona when `type 0` is absent over XPC):
   - `LocalStorageFileProvider` launched via `runningboardd` and remained healthy (`fileproviderd`, `bird`, `MobileSafari`, `appstored`, `installcoordinationd` all running).
   - `FPItemManager fetchRootItemForProviderDomain:` (`LocalStorage`) succeeded (`err=(nil)`), `DOCDownloadSettings fetchDefaultDownloadsLocationItem:` resolved `Downloads` (`err=(nil)`), and `DOCDownloadImportManager importPlaceholderAtURLToDownloadsDirectory:completion:` imported into `File Provider Storage/Downloads/` (`err=(nil)`) with **zero** new CrashReporter `.ips` entries for `BrowserEngineKit.Intermediary`, `LocalStorageFileProvider`, `fileproviderd`, `Files`, `appstored`, or `installcoordinationd`. (Full boot-time XPC serving of `type 0` by `/mnt1/usr/libexec/usermanagerd` requires next `fw provision` + reboot and remains unverified until hardware provision.)

### 5.2 Host Test Suites (macOS)
- `./device/usermanagerfix/build.sh` — Mode 1 host unit tests + fat `arm64 + arm64e` `/usr/lib/l8usermanager.dylib` verification.
- `./device/filesfix/build.sh` — `l8files` host self-tests + fat build.
- `Tests/lhook-session-tests.py`, `Tests/provision-guards-tests.py`, `Tests/roothide-workflow-tests.py`, `Tests/python-workflow-tests.py`, `Tests/l8boot-tests.py`, and `make test`.
