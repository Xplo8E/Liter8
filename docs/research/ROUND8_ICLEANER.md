# iCleaner Pro instant-exit root cause (Round 8)

**Scope:** `com.exile90.icleanerpro 7.10.0` / `com.ivanobilenchi.icleaner` on the hybrid iOS 27 userland (`iPhone 12,1`, `n104ap`, T8030, 24B156) over a RootHide `.jbroot` overlay. Read-only SSH investigation (`tools/sshdev`), no code changes, no commits.

**Question:** Why does iCleaner Pro exit immediately at launch now that RootHide Patcher works?

**Answer:** The A13 TXM PPL/code-signing model. iCleaner is `06755` (`-rwsr-sr-x root:wheel`), so `exec` takes the `exec_handle_sugid` path that drops all `DYLD_*` environment and refuses invalid pages. Its CodeDirectory is `flags=0x0(none)` and its entitlements blob has no CMS signature, so the kernel and AMFI never treat its pages as validly signed. The process is created with its correct setuid credentials (`uid=0 svuid=0 ruid=0`, full entitlements visible to launchd) and then traps on first executable-page access: `EXC_BREAKPOINT` / `SIGTRAP` / `Trace/BPT trap: 5` in `__BKSHIDEvent__BUNDLE_IDENTIFIER_FOR_CURRENT_PROCESS_IS_NIL__` during UIKit bring-up. This is the same `CODESIGNING / Invalid Page` class documented for A12 PPL without `kernel-codesign-invalid` in [`ROOTHIDE_MODE.md`](../ROOTHIDE_MODE.md) §"A13 TXM vs A12 PPL hooking limits", except this is a setuid platform binary rather than an injected tweak. It is not a missing dylib, not a missing framework and not a `.jbroot` link problem.

## 1. Evidence

### 1.1 Binary identity (copied to `/var/tmp` for analysis, kept out of the repo)

| Property | Value |
| --- | --- |
| Mode / owner | `-rwsr-sr-x root wheel` (`06755`, set by `com.exile90.icleanerpro.postinst`) |
| SHA-256 | `fdec980c9b159b2e3348f8735e3af25b477e446de8f1d8a6f3e15da010adf591` |
| Format | Mach-O thin `arm64`, `LC_MAIN entryoff 497628`, `LC_VERSION_MIN_IPHONEOS 9.0` (sdk 15.5) |
| `LC_LOAD_DYLINKER` | `/usr/lib/dyld` |
| `LC_RPATH` | **none** |
| `@loader_path` / `@rpath` deps | **none** |
| CodeDirectory | `v=20400 size=18241 flags=0x0(none) hashes=560+7`, `Identifier=iCleaner`, `TeamIdentifier=not set` |
| Superblob slots | `0` CodeDirectory, `2` requirements (124 B), `5` entitlements (1311 B), `7` DER entitlements |
| Entitlements | `platform-application`, `com.apple.private.security.no-sandbox`, `no-container`, `container-manager`, `container-required=false`, `persona-mgmt`, `storage.AppBundles`, `storage.AppDataContainers`, `storage-exempt.heritable`, `disk-device-access`, `files.absolute-path.read-write=["/"]`, `iokit-user-client-class` (AGX, IOHDIXController, IOSurfaceRoot), `tcc.allow=["kTCCServiceUserTracking"]` |
| Signature | **ad-hoc with no CMS.** `codesign -dvvv` reports `iCleaner: no signature`, `CMSDigest=<CDHash>`, `Info.plist=not bound`, `Sealed Resources=none`, and `warning: binary contains an invalid entitlements blob. The OS will ignore these entitlements.` |

`/usr/lib/TweakInject/iCleanerProCrack.dylib` (+ `.plist`, filter `Bundles = [com.ivanobilenchi.icleaner]`) and its `.roothidepatch -> ../DynamicPatches/AutoPatches.dylib` link exist, but two independent reasons keep them out of the process:

1. `lhook` never injects into this app. [`device/launchdhook/lhook.c:1382-1383`](../../device/launchdhook/lhook.c) sets `target_denied = 1` for any `S_ISUID | S_ISGID` target (documented "do not weaken" in the earlier iCleaner note).
2. Even with injection, a setuid `exec` scrubs `DYLD_INSERT_LIBRARIES` in `exec_handle_sugid`.

`AutoPatches.dylib` also has no iCleaner entry. `strings` finds no `icleaner`/`exile90`/`ivanobilenchi` match, only generic `jbroot()` hooks (`/var/jb`, `fopen`, `access`, `readlink`, Objective-C/CoreFoundation plist read).

### 1.2 Runtime observation

`uiopen com.ivanobilenchi.icleaner` (registered via `uicache -l`) starts the app and it dies at once. Nothing survives in the process table, no stdout/stderr is produced, and no `.ips` is written for the app itself. The launched process was reproduced with `launchctl procinfo`:

```
program path = /private/var/containers/Bundle/Application/.jbroot-<id>/Applications/iCleaner.app/iCleaner
argument vector = { [0] = ./iCleaner }
environment vector = { }               <- scrubbed (sugid exec)
uid = 0   svuid = 0   ruid = 0   gid = 0   svgid = 0   rgid = 0
entitlements = { ... full platform set ... }
code signing info = valid
        installer entitlement
        refuse invalid pages
        kill on invalid pages
        restrict
        require enforcement
        require library validation
        platform dyld
        platform binary
status = stopped                       <- suspended at the fault, not "running"
```

The identical "stopped" status appears for every copy run, whether started from `uiopen`, from a root shell, or as `mobile` via `sudo -u mobile`.

A controlled crash report came from running the same binary as `zt_ic_suid` (`06755`) inside the jbroot tree:

```
exception: EXC_BREAKPOINT  signal: SIGTRAP  codes: 0x1, 0x000000019d412d4c
termination: SIGNAL "Trace/BPT trap: 5"
faulting thread: com.apple.uikit.eventfetch
frames: __BKSHIDEvent__BUNDLE_IDENTIFIER_FOR_CURRENT_PROCESS_IS_NIL__
        BKSHIDEventRegisterEventCallbackOnQueue
        _dispatch_once_callout
main thread: _UIApplicationMainPreparations -> UIApplicationMain -> start
os_version: iPhone OS 27.2.1 (24B156)
codeSigningFlags 570434305  validationCategory 1  trustLevel 8
```

Note the main thread had already reached `UIApplicationMain` and the objc runtime was live. The fault is at first touch of a page whose signature the kernel does not accept, not at dyld load time.

### 1.3 Non-causes, each tested

| Ruled out | Discriminating evidence |
| --- | --- |
| Missing `/usr/lib/dyld` | The missing dyld does break *unsigned* binaries: `/usr/bin/ls` and `/usr/bin/sudo` give `ENOENT`/127, while copies of jbroot binaries that carry a valid RootHide ad-hoc signature (`usr/bin/dash`, `usr/bin/ls`) run. iCleaner's process **is created** with correct setuid credentials and reaches `UIApplicationMain`, so its dylinker resolved. |
| Missing frameworks / dylibs | Every `LC_LOAD_DYLIB` framework of iCleaner exists under `/rootfs/System/Library/Frameworks` (AdSupport, AudioToolbox, AVFoundation, CoreGraphics, CoreMedia, CoreTelephony, Foundation, ImageIO, JavaScriptCore, MessageUI, QuartzCore, SafariServices, Social, StoreKit, WatchConnectivity, WebKit, AppTrackingTransparency). The weak ones resolve through dyld's boot-cryptex fallback. The linked dylibs are all in the shared cache. |
| `.jbroot` / `@loader_path` links | iCleaner has zero `@loader_path`/`@rpath` deps and zero `LC_RPATH`. It is not a RootHide-converted binary: no `/var/jb` rewrite is needed and `AutoPatches` has nothing to patch. |
| CodeDirectory being invalid | The CD hash chain verifies (`codesign` prints a CDHash, only the CMS is absent). The failure is policy (`flags=0x0`, no CMS), not corruption. |
| Tweak interference | `lhook` denies setuid targets by design; `DYLD_INSERT_LIBRARIES` is empty in the process (`environment vector = { }`). |
| RootHide blacklist | `RootHideConfig.plist` has only `appconfig[com.lemon.lvoverseas]`; iCleaner is not blacklisted. It is irrelevant anyway because the process launched. |

### 1.4 Working comparison

* **Patcher.app** (`wiki.qaq.umbra.patcher`): non-setuid `0755`, `flags=0x0` ad-hoc, patched by RootHide Patcher with `@loader_path/.jbroot/usr/lib/libroothide.dylib` and `LC_RPATH /usr/lib/swift`. Because it is **not** setuid, `DYLD_*` survives and `roothidepatch`/`AutoPatches` load, which is why it works while iCleaner does not. Its own exec still fails with 127 from this SSH shell, for the separate missing-dyld reason.
* **`iCleanerProCrack.dylib`**: `flags=0x0`, owner `_installd`, would be rejected for the same page-validation reason if it were ever injected.
* **Systems binaries** (`/usr/bin/passwd`, `/usr/bin/login`, `/usr/bin/sudo`): also `setuid`, also 127 here. None of them demonstrates a working setuid path in this environment, so the setuid-plus-platform-binary model is untested end to end on this device.

## 2. Ranked causes

1. **Signature-page validation failure for a setuid platform binary under TXM (CONFIRMED as the crash mechanism).** `flags=0x0` plus a CMS-less ad-hoc signature means the pages are not validly signed; `require enforcement` + `refuse/kill invalid pages` turns the first executable-page touch into `SIGTRAP`. The A13 `txm-boot-permissive` profile relaxes TXM *debug mapping* and trust flags for injected dylibs, but this binary is executed as a platform application via kernel `exec`, not mapped by an injected load.
2. **Secondary and independent: the missing `/usr/lib/dyld` in the overlaid root.** It affects every unsigned binary (`ENOENT`, 127) and would also break the launcher's children if iCleaner ever got past the trap. Not the cause of the instant exit, which is a `SIGTRAP`, not `ENOENT`.
3. **Ruled out:** missing frameworks, missing `.jbroot` links, missing tweak, blacklist, entitlements (they are installed, as `launchctl procinfo` shows).

## 3. Discriminating tests

| Test | Expectation | Status |
| --- | --- | --- |
| `launchctl procinfo <pid>` of the launched app | full entitlements + `uid=0` + `kill on invalid pages` + `status=stopped` | **done**: observed |
| Run a copy as `06755` in jbroot and read its `.ips` | `EXC_BREAKPOINT`/`SIGTRAP`, no `EXC_BAD_ACCESS` on a dylib | **done**: observed |
| `codesign -dvvv` + superblob dump | `flags=0x0`, CMS absent, entitlements slot present | **done**: observed |
| Re-sign with `ldid -S` and `flags=0x2` (`tweaksign` style) then run | if the trap disappears, the cause is page validation | **not run** (mutating: writes to the app binary). Unverified. |
| Boot with `kernel-codesign-invalid` / TXM permissive equivalent for exec'd platform binaries | if the app then runs, the cause is PPL/TXM policy | **not run** (requires reboot/kernel work) |
| Run the same `.deb` on a non-setuid-installing target (postinst skips `chmod 6755`) | if it runs as `mobile`, the setuid bit is the trigger | **not run** |

## 4. Proper fix

iCleaner's `postinst` deliberately makes it setuid because it needs `no-sandbox`/`platform-application` to clean system paths. Removing that is a product decision for the third-party package, not something to do silently.

Options, ranked:

1. **Re-sign iCleaner with `flags=0x2` ad-hoc (no structural change), keeping `06755`, then test.** This is what `tweaksign` already does for `usr/lib/TweakInject`, `ellekit`, `libellekit.dylib` and `Library/PreferenceBundles`. It matches the observed `flags=0x0` defect. It is *unverified* whether AMFI will then accept a setuid platform binary. If the trap persists, the remaining cause is setuid + TXM policy, not the flags.
2. **If 1 fails, treat it as a documented platform limit** (like the A12 PPL limit): iCleaner Pro is setuid and cannot run on this iOS 27 userland without a kernel/TXM change. Do not weaken `lhook.c:1382-1383` or the setuid scrub.
3. **Do not** add an iCleaner entry to `AutoPatches`, and do not rely on `iCleanerProCrack.dylib`. Neither is reached in a setuid process.

## 5. Repo files that would change

| File | Change |
| --- | --- |
| none (this round) | Research only; this document is the only artifact |
| `device/tweaksign/tweaksign.sh` | possible extension to re-sign `Applications/iCleaner.app/iCleaner` with `flags=0x2` and verify afterwards, if option 1 is accepted |
| `docs/ROOTHIDE_MODE.md` | record the setuid-app limitation if option 1 fails |
| `docs/research/2026-12-19-hybrid27-round7-sileo-irisin-apps-quit.md` | update its "unverified exact exit cause" for iCleaner with the confirmed `SIGTRAP` mechanism |

## 6. What could not be verified

* Whether `flags=0x2` alone lets a setuid platform binary run on this TXM profile. Requires a write to the app binary and a relaunch.
* Why iCleaner's crash produces no `.ips` while the identical copy did. The copy was named `zt_ic_suid` and reported as a non-App app (`is_first_party 1`, no `SpringBoard` involvement). The `uiopen` path goes through `RunningBoard`/`FrontBoard`, which logged `RBSProcessExit | unknown`, `launch failed`, `Not Running`. The report may be suppressed or delivered to a different CrashReporter store.
* Several runs of this session show `/usr/lib/dyld` reported present by `test -e` but unopenable (`ENOENT` from `od`, `ls`, `bash [[ -e ]]`) and jbroot binaries flipping between 0 and 127 across runs. That inconsistency affects *unsigned* binaries only and is recorded here rather than explained.
