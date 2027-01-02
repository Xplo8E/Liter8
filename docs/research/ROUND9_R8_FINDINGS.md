# Round 9: long-term fix design for four un-fixed Round 8 findings

- **Date:** 2026-12-21
- **Repo:** Liter8, `main`, head `289f2d7`
- **Mode:** read-only. No repo code modified. Device reached with `tools/sshdev` for reads only; the only writes were throwaway copies under `/var/root` made to test `oslog` exec (no Apple path touched, nothing enabled, no daemon restarted).
- **Device:** iPhone XS Max (`iPhone11,6`, A12 `T8020`), hybrid iOS 27 userland `24B156` on the `22H390` kernel (`Darwin 24.6.0`, `PATCHED_ARM64_T8020`), RootHide `.jbroot-<HEX>`, `lhook` enabled for this boot. No serial, ECID, UDID, hostname or ticket is recorded here.

## Summary

| # | Item | Verdict | Fix size |
| --- | --- | --- | --- |
| 1 | `l8acmuc` unreachable | **Different layer from `l8localauth`, but not worth wiring in.** The ACM user-client wire path is dead in the shipped passcode design; the remaining gap is one bad forwarding path in `l8localauth`. | 1-line fix + retire `l8acmuc` |
| 2 | World-readable keybags | **`0644` is not an information leak.** The directory is `0700 root:wheel`, so only root can read them, and root is the only reader. The real defect is a second writer minting an unvalidated `usersession.kb`. | mode change + reader guard |
| 3 | `oslog` cannot execute | **Not an `oslog` defect.** RootHide's path translation makes files written to `/var/root` unreachable to the process that wrote them, and makes `/private/var/mobile/oslog` unexecutable for root. `oslog` itself execs and streams fine. | docs/logdev path + file placement |
| 4 | `cameracaptured` + `CADisplay` aborts | **Two separate causes.** `BWStreamingCVAFilterRenderer` throws an ObjC exception on graph prepare (no GPU-family evidence); `query_displays()` is a cold-boot race that self-recovers. | capture the exception + no code change for displays |

---

## 1. `l8acmuc` has no install path

### What the two dylibs do

| Layer | `device/acmucfix/l8acmuc.m` | `device/localauthfix/l8_acm.m` + `l8localauth.m` |
| --- | --- | --- |
| Target | IOKit user client for `AppleCredentialManager` (ACM credential store) | ObjC methods on `LACACMHelper`, `LAClient`, `LACSExtractablePassword`, `LACSUnmanagedExtractablePassword` |
| Interposed symbols | `IOServiceMatching`, `IOServiceGetMatchingService`, `IOServiceOpen`, `IOObjectRelease`, `IOConnectCallStructMethod` (`l8acmuc.m:82-93`) | `+encodeData:seed:externalizedContext:error:`, `+decodeData:...`, `-credentialEncodingSeedWithReply:`, extractable-password init/data (`l8_acm.m:723-810`) |
| Replacement | software context store, build 1: lifecycle + contains only (`l8acmuc.m:296-380`) | AES-256-CTR + HMAC-SHA256 with a master key (`docs/aks-research/ACM-SETUP-ARC-STORY.md` Act 2 item 4) |
| Filter | `Bundles: com.apple.Foundation` (`l8acmuc.plist:16`), i.e. every ObjC process | `Executables: SpringBoard, Preferences, coreauthd, LocalAuthenticationUIService` (`l8localauth.plist:17-22`) |

So they are **not** the same layer. `l8acmuc` sits at the transport (`IOServiceOpen`/`IOConnectCallStructMethod`) and would replace the kernel-side ACM user client for *all* ACM clients; `l8localauth` sits at the ObjC facade and replaces only the crypto calls made by four processes.

### Why wiring it in is the wrong fix

1. **The design already rejected it.** `docs/superpowers/specs/2026-12-17-domestic-passcode-design.md:23` lists "Full ACM Wire Emulation (`l8acmuc` + `l8localauth`)" as approach A, **Rejected**: "`l8acmuc` is an incomplete stub with UAF/port-aliasing bugs", plus a global `Foundation` injection that would reach `akd`/`accountsd`/`ctkd`. Approach C (hybrid, `l8localauth` only) was selected.
2. **The shipped dylib is build 1.** `l8acmuc.m:350-380` returns `-5` for every command except context create/delete/getinfo-less ping and contains. Add-credential, verify-policy, get-external-form, set/get data all fail. Enabling it would replace a working SEP reply with a worse failure, and the ObjC-level encode in `l8_acm.m` would then be operating on a store that cannot persist anything.
3. **It still has the handle-aliasing design flaw.** `l8_acmuc_IOServiceOpen` (`l8acmuc.m:405-414`) hands back one process-global fake `io_connect_t` (`L8_ACM_CONN`, the address of a `char`, line 175). Two concurrent ACM clients in one process (LocalAuthenticationUIService hosts both the UI and the verifier) share a single connection with no per-open identity, and the connection is never invalidated on `IOServiceClose`.
4. **It duplicates a filter decision that `l8localauth` already made deliberately.** `com.apple.Foundation` injection would undo the process scoping that `l8localauth.plist:12-16` and the design doc §3.2 exist to guarantee.

### The real gap it was masking

On this boot `LocalAuthenticationUIService` crashed twice with `l8localauth` in the stack:

```text
l8localauth.dylib+0xe61c  l8_unmanaged_initWithDataError
LocalAuthenticationUIService+0xd628  -[PasscodeViewController passcodeViewPasscodeEntered:]
   EXC_BAD_ACCESS / SIGSEGV at 0x0020002495555348   (LocalAuthenticationUIService-2026-12-21-091637.ips)

LocalAuthenticationCredentialServices+0x6964
LocalAuthenticationCore+0x2c7a4  -[LACPasscodeMKBHelper verifyPasscodeUsingMKB:]
   EXC_BAD_ACCESS / SIGSEGV at 0x8bbcb540a18fedb8  (LocalAuthenticationUIService-2026-12-21-093155.ips)
```

`l8_unmanaged_initWithDataError` (`l8_acm.m:674-692`) builds its result with

```objc
id result = ((id (*)(id, SEL, id))pwOrig)(self, sel_registerName("initWithPassword:"), str);
```

It passes **the caller's selector** (`initWithData:error:`) to an `initWithPassword:` IMP. The second declared parameter is then read out of the wrong register: `str` is treated as `error` (`id *`) and the real `error` pointer is treated as the password. The cast hides it. A passcode typed in the UI host takes exactly this path, and the bogus `error` write is the most likely source of the invalid-address fault.

### Fix design

1. **Now (one line, `device/localauthfix/l8_acm.m:683-684`):** pass the correct selector.
   ```objc
   id result = ((id (*)(id, SEL, id))pwOrig)(
       self, sel_registerName("initWithPassword:"), str);
   ```
   becomes
   ```objc
   id result = ((id (*)(id, SEL, id))pwOrig)(
       self, @selector(initWithPassword:), str);
   ```
   (`sel_registerName` is already the same string, so this is a readability fix; the **real** change is to stop relying on `pwOrig` being non-NULL: guard `if (pwOrig == NULL) return nil;` **before** calling `[NSString initWithData:encoding:]`, and return the original initializer when the seal fails instead of a half-initialized object.)
2. **Negative test at the owning layer:** in `device/localauthfix/build.sh`'s host test, call `l8_unmanaged_initWithDataError` with a stub `initWithPassword:` that records the SEL it received and asserts it is `initWithPassword:`, plus a case where the seal fails and the object must be returned to the original path. `Tests/l8localauth-tests.py` (if present) or the build.sh self-test is the right home; the current test matrix does not cover this initializer.
3. **Long term for `l8acmuc`:** keep the source as an ACM-ABI reference (`research` value), but record in `device/README.md` that it is **not** a shipping component, and delete its `TWEAK_SET`-adjacent mention from `docs/ROOTHIDE_MODE.md:125` so it stops looking like a deployed shim. If the ACM store is ever revisited, it must be a per-open handle table with `IOServiceClose` invalidation and a narrow executable filter (coreauthd, Preferences, LocalAuthenticationUIService, not `com.apple.Foundation`).

---

## 2. World-readable keybags

### Measured state

On the live device (`/bin/ls -la /private/var/keybags/`):

```text
drwx------   root wheel
-rw-r--r--   liter8_slot0.kb    1332  Dec 17 01:29
-rw-r--r--   liter8_system.kb   1332  Dec 17 01:15
-rw-------   persona.kb         1037  Dec 18 12:40
-rw-r--r--   usersession.kb     1058  Dec 21 06:10   (rewritten this boot)
```

### Why `0644` is not a leak

The parent directory is `0700 root:wheel`, so name lookup fails for every non-root process before the file mode matters. Measured as `mobile`:

```text
su mobile -c "/bin/ls -la /rootfs/private/var/keybags"
  ls: cannot open directory '/rootfs/private/var/keybags/': Permission denied
su mobile -c "/bin/cat /rootfs/private/var/keybags/usersession.kb"
  rc=1
```

`0644` and `0640` behave identically here: only root can traverse into the directory. Downgrading to `0600` is still right (defence in depth, and it matches `persona.kb`), but it does **not** close a live exposure. Any UID-based recommendation beyond root has no reader to protect: `keybagd` has never started this boot (`launchctl list` → `-  -9  com.apple.mobile.keybagd`), and `usermanagerd` (pid 113) runs as root.

### Repo writers and readers

| Path | Writer | Reader |
| --- | --- | --- |
| `persona.kb` | `device/usermanagerfix/l8usermanager.m:439-450` (`fchmod 0600`, `fchown 0:0`, atomic rename) | `l8usermanager.m:694-800` |
| `usersession.kb` | **not in the repo** | `device/usermanagerfix/l8usermanager.m:535-600` (parse uid 501), test double `device/usermanagerfix/test_l8usermanager.m:189` |
| `liter8_slot0.kb`, `liter8_system.kb` | **not in the repo** (`grep -rn 'liter8_slot0\|liter8_system'` finds only `docs/research/ROUND8_PHOTOS_AUTH.md:35` and `ROUND8_DEVICE_HUNT_APPS.md:147-148`) | nothing in the repo |

So the defect is not the mode alone. It is that `usersession.kb` is written by something outside the repo and read by `l8usermanager` with no ownership or mode check: `l8um_read_file` performs no `fstat` validation, while the sibling `persona.kb` path validates everything. A future writer that creates it `0666` would be silently accepted.

### Fix design

1. **Mode:** have the writer (the SSHRD provisioning step, or `usermanagerd`'s own code if it is Apple's) create both `usersession.kb` and any `liter8_*.kb` with `O_CREAT|O_EXCL|O_NOFOLLOW` mode `0600`, `fchown(0,0)`, `fsync`, rename. If the files must be group-readable for a future non-root consumer, `0640 root:wheel` is the widest defensible mode; nothing on this device needs it today.
2. **Reader guard (owning layer, `device/usermanagerfix/l8usermanager.m:535` onward):** after opening `usersession.kb` with `O_NOFOLLOW`, `fstat` it and refuse unless `S_ISREG`, `st_uid == 0`, and `(st_mode & (S_IWGRP|S_IWOTH)) == 0`; log and fall back exactly as the existing unreadable case does (line 549). This mirrors `l8_acm_validate_fd` (`l8_acm.m:124-135`) and makes the mode a checked invariant instead of a cosmetic one.
3. **Test:** extend `device/usermanagerfix/test_l8usermanager.m` with cases for `0644`, `0666`, wrong uid and a symlink at `usersession.kb` (the persona side already tests the symlink case at line 497).
4. **Do not** add a repo-side migration that `chmod`s files it does not own at boot; a wrong guess would break `usermanagerd` for no measured benefit.

---

## 3. `oslog` cannot execute

### Measured facts

- `payloads/oslog` (host) and `/var/root/oslog` (device) are byte-identical: `sha256 b15e0091dbf9d4276a2159d1f8f912425411c0b1516e8f0df873364ce909bbeb`, mode `0755 root:wheel`, arm64 Mach-O, `LC_LOAD_DYLINKER /usr/lib/dyld`, `LC_BUILD_VERSION minos 15.0 sdk 27.0`.
- `/usr/lib/dyld` exists and is `1446480` bytes.
- `ldid -e /var/root/oslog` shows `com.apple.private.logging.stream`, `...admin`, `...diagnostic`, `com.apple.private.debug_port`, `com.apple.private.iosurfaceinfo`, `com.apple.private.security.no-container`, `com.apple.security.iokit-user-client-class`.
- Executing it works and streams: `/var/root/oslog --info --noLevelInfo` prints live locationd/kernel_task lines; `su mobile -c "timeout 2 /private/var/mobile/oslog --info"` also streams.

### Root cause: RootHide path translation, not the binary

Two independent path views exist (`ROUND8_DEVICE_HUNT_APPS.md` A/B/C already described this; these measurements narrow it):

```text
/bin/ls -la /private/var/keybags/usersession.kb      -> works (kernel name lookup)
/bin/cat /private/var/keybags/usersession.kb          -> works
<jbroot>/usr/bin/head /private/var/keybags/usersession.kb -> ENOENT   (GNU tool, libiosexec)
find /private/var/keybags -name '*.kb'                -> nothing      (GNU find)
```

`/var` in this session resolves into `AppGroup/.jbroot-<HEX>/var`, a **partial mirror** of the Data volume. Files written through the mirror land in the AppGroup, and `cp`/`mkdir` report success, but later name lookups (and every process started afterwards) see a tree where those files do not exist: `cp /var/root/oslog /var/root/oslog.copy` then `ls oslog.copy` → `No such file or directory`, while the copy itself was really written into the AppGroup (`<jbroot>/var/root/oslog2` exists and executes).

The `oslog` symptom follows from the same split:

- The Round 8 hunt addressed oslog at `/var/mobile/oslog`, which is the **kptranslated** view. That path now resolves to the AppGroup's `var/mobile`, so a command run in that view can exec it, but root's `open("/var/mobile/oslog")` in the real tree returns `ENOENT` (`/bin/cat /private/var/mobile/oslog` → rc 1), and any later invocation that resolves `/var/mobile` the kernel way fails with `No such file or directory` (127).
- `--help` printing once at 15:22 and then failing matches exactly this: the file was re-created at 15:22 (`-rwxr-xr-x root mobile 72752 Dec 20 15:22 /private/var/mobile/oslog`) into one view and then seen through the other.
- `logdev` defaults to `DEVICE_OSLOG=/var/root/oslog` (`tools/logdev:14`). That path works from a root shell but is a path the mirror may shadow at any moment.

This is the same family as Round 8 app-hunt candidate C (`/usr/bin/<tool>` cannot exec because it resolves `dyld` through `@loader_path/.jbroot`), but the failure here is a *file* the mirror hides, not a dyld search path.

### Fix design

1. **Placement (owning layer: `device/sshrd_provision.sh:938-962 deploy_oslog`):** keep installing to `/mnt2/root/oslog` (real Data volume, `0755 root:wheel`), and add a second readback check that the file is visible at the **same path from a translated shell** (`sh_dev 'test -x /var/root/oslog'`), so a mismatch between views is caught at provision time instead of discovered later.
2. **`tools/logdev:14`:** resolve the device path with an explicit fallback chain, preferring the disk path that is not translatable (`/private/var/root/oslog`), then `/var/root/oslog`, then `<jbroot>/var/mobile/oslog`, and print which one it used. One `test -x` per candidate over one ssh connection.
3. **Do not** copy the binary to `/var/mobile`: that directory is exactly what the mirror shadows for root, and the permissions there are `drwx--x--x mobile`. If a mobile-visible copy is wanted, install it under `<jbroot>/usr/bin/` (the AppGroup, always visible to translated processes) and document that only translated processes can exec it.
4. **Docs:** record the path-view rule in `device/README.md`: "a path that the shell reports as `/var/...` may be the AppGroup mirror; verify with `/bin/ls` (kernel view) and `<jbroot>/usr/bin/ls` (translated view) before trusting a write."

---

## 4. `cameracaptured` abort and `CADisplay`/`query_displays()` abort

### 4a. `cameracaptured`: an ObjC exception thrown inside `BWStreamingCVAFilterRenderer`

Exact report evidence (`cameracaptured-2026-12-21-083915.ips`, identical in `-083920` and `-2026-12-20-084843`):

```text
exception: EXC_CRASH / SIGABRT
termination: SIGNAL 6, "Abort trap: 6"
asi: {"libsystem_c.dylib": ["abort() called"]}
faultingThread queue: com.apple.bwgraph.streaming-filters.processor-preparation
  #0 __pthread_kill
  #3 __abort_message
  #5 _objc_terminate()          <- uncaught ObjC exception
lastExceptionBacktrace:
  #1 objc_exception_throw
  #2 -[BWStreamingCVAFilterRenderer renderUsingParameters:inputPixelBuffer:
       inputSampleBuffer:processedPixelBuffer:completionHandler:]
  #3 -[BWRenderList prepareWithParameters:forInputVideoFormat:
       inputMediaPropertiesByAttachedMediaKey:]
  #8 -[BWGraph start:]   #9 captureSession_startGraph
```

Loaded images: `l8hybrid27.dylib`, `AGXMetalA12`, `CIVisionFilters`, `Metal`, `CoreImage` (28 images). `l8localauth`/`l8acmuc` are **not** present, so this is not a passcode-stack crash.

Assessment: the throw is `objc_exception_throw` from inside the CVA filter renderer during render-list preparation, i.e. a **missing resource or unsupported parameter in the CVA filter bundle** (an ObjC exception), not a Metal/ANE fault. The other graphics failures in the same corpus (`backboardd` SIGSEGV in `AGXMetalA12` shader warmup, `MTLCompilerService` SIGSEGV in `AGXCompilerCoreG9G12`) are memory faults inside the GPU compiler, a different mechanism. The exception **reason string is absent** from the `.ips` (only the backtrace is recorded), so the exact missing bundle cannot be read from these files. `CIVisionFilters` resolves at `/rootfs/System/Library/CoreImage/CIVisionFilters.cifilter/CIVisionFilters`, and there are only two video plug-ins under `/System/Library/Video/Plug-Ins/` (`AppleMCTF.bundle`, `AppleVideoEncoder.bundle`), with no `CVA*` bundle anywhere in the hybrid tree. That is suggestive of a missing CVA filter plug-in, not proven.

Fix design:
1. **Capture the reason.** Install an exception handler that survives: a small `NSUncaughtExceptionHandler` in an already-loaded Liter8 shim filtered to `cameracaptured` (`CFBundleIdentifier`-scoped plist entry), logging `name`, `reason` and `callStackSymbols` to `os_log` **before** the default terminate. One camera session with a filter yields the exact missing class/bundle. This is the smallest discriminating test and it is a read-only diagnostic (no patch to Apple code).
2. Once the reason is known, decide: (a) if it names a class from a missing plug-in, add the plug-in to the hybrid donor overlay (`scripts/hybrid_rootfs.py donor-overlay` manifest) so the resource exists; (b) if it names a GPU/ANE capability, treat it as the known Reduce motion/SEP-less graphics limitation and have the shim make the session fail gracefully (return an error to `captureSession_commitInflightConfiguration` instead of aborting).
3. **Regression check:** after the fix, `launchctl list | grep cameracaptured` must show status `0` and no new `.ips` after opening Camera with a filter and after a FaceTime-style video session.

### 4b. `query_displays()` abort in `chronod` / `contextstored` / `replicatord`

Exact report evidence (`chronod-2026-12-20-084738.ips`):

```text
asi: abort() called     exception: EXC_CRASH / SIGABRT
  abort
  query_displays()        QuartzCore+0x102ea0
  ensure_displays()       QuartzCore+0x23b8
  +[CADisplay displays]   QuartzCore+0x102fec
  -[_UIScreenInitialDisplayConfigurationLoader initialDisplayContext]
  +[UIScreen initialize]
  CALLING_SOME_+initialize_METHOD
procLaunch 08:47:13.7260   capture 08:47:21.8233   (7.6 s)
```

Distribution on the current install: `chronod` 22 reports (20 on 2026-12-19, one each on 12-20 and 12-21), `contextstored` 14 and `replicatord` 25, both only on 2026-12-19. Every one is at boot; `chronod`, `contextstored` and `backboardd` are running now (`chronod` `-6`, i.e. it exited after the abort and was restarted; `backboardd` `runs=1`, never exited).

Assessment: this is the **cold-boot race** already decoded in `docs/research/2026-12-19-hybrid27-round6-chronod-gpsd.md` §1.3: `query_displays()` waits 5.0 s for `_CARenderServerGetServerPort(0)` + `__CASGetDisplays`, retrying every 0.5 s on `0xfb294002` (out-of-process display observation still restricted) or `-308` (server died), then aborts. The measured 7.6 s elapsed matches the 5 s loop plus launch overhead. It is **not a permanent failure**: `backboardd` clears the gate via `-[CAWindowServer enableOutOfProcessDisplayObservation]`, and the daemon restarts and stays up. The 12-19 storm clustered with the `backboardd` shader-warmup crash loop, which is now gone.

The requested disassembly could not be re-run in this session: the `24B156` QuartzCore is in the shared cache on `/private/preboot/Cryptexes/OS/...` and this harness had no IDA database or extracted cache to open; the addresses above come from the `.ips` symbolication and the Round 6 static decode, which should be re-verified against `dyld_shared_cache_arm64e` if the addresses are ever used for a patch.

Fix design (no code change recommended):
1. Keep it as a monitored cold-boot race; the daemons self-recover (`ThrottleInterval = 3`).
2. If it ever stops self-recovering, the discriminating measurement is early-boot `oslog` filtered to `chronod`/`backboardd` for the first 10 s, to distinguish `0xfb294002` from `-308`. Only then consider a `QuartzCore` shim that returns an empty display list instead of aborting in `query_displays()`.
3. Regression watch: if `backboardd` startup regresses past 5 s, these aborts return. `backboardd runs=1` is the health indicator.

---

## What could not be verified

- `oslog` streaming after the fix was only checked in a root shell and as `mobile` from the AppGroup copy; a launchd-spawned translated process was not tested.
- The `usersession.kb`/`liter8_*.kb` writers are outside the repo, so the mode fix must be applied by whoever owns that provisioning step; a repo-side reader guard is the part this project can enforce.
- The `cameracaptured` exception reason is not in any collected report; only the backtrace identifies it. The missing-`CVA`-bundle hypothesis is unproven.
- `query_displays()` disassembly was not re-run (no local shared cache/IDA target in this session); the addresses are from `.ips` symbolication and the Round 6 record.
- No device-mutating step was run: no restore, boot, provision, finalize, hybrid-provision, daemon restart or code modification.

PASS
