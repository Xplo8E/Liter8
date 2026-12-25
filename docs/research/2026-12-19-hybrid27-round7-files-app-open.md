# Hybrid iOS 27 Round 7 — Files App Not Opening Files (`files-app-open`)

- **Date:** 2026-12-19
- **Target:** iPhone XS Max (`iPhone11,6`, `d331pap`), iOS 27.2.1 (`24B156`) userland on iOS 18.7.12 (`22H390`) kernel/SEP, booted on the 2,051-record `boot-hybrid-sep` + `normal-hybrid-sep` build (`19:40:02` boot).
- **Scope:** Read-only Phase 1 investigation (no source edits, no device config changes; ephemeral read-only probe and temp files removed and verified absent; `iproxy 2256` closed). Randomized `.jbroot-<16HEX>` and container UUIDs are redacted.

---

## 1. Executive Summary

**Primary root cause (confirmed live + kernel binary proof):** Every time `Files.app` (`com.apple.DocumentsApp`) taps a file, `QuickLook` -> `AppIntents` -> `URL.bookmarkData(...)` -> `FPCreateBookmarkableStringFromDocumentURLWithOptions` -> `FileProviderOverride` sends `bookmarkableStringFromDocumentURL:options:completionHandler:` synchronously to `fileproviderd[1815]`. `fileproviderd` delegates to the new iOS 27 XPC service **`com.apple.FileProviderResolver.Service`** (`/System/Library/PrivateFrameworks/FileProviderResolver.framework/XPCServices/ResolverService.xpc`), which carries entitlement `com.apple.private.sandbox.profile:embedded = fileprovider-resolver-service`. That builtin Seatbelt profile exists in `24B156` `kc24.bin` (`0xa1e022`) and **does NOT exist** in `22H390` `Sandbox.kext`. The `22H390` kernel kills `ResolverService` on `execve()` with:

```
kernel(Sandbox)[0] <Error>: Sandbox: hook..execve() killing com.apple.FileProviderResolver.Service[pid=10895, uid=501]: (err=22) failed to assign builtin profile
```

**Ruled out:** Round 6's narrowing of `device/filesfix/l8files.plist` (commit `20a5795`) did **NOT** cause this failure. `l8files.dylib` is still mapped in `Files` (`com.apple.DocumentsApp` remains in `Bundles`, `fileproviderd` remains in `Executables`), and `<jbroot>/.liter8-files` is dormant (renamed `.liter8-files.pre-provision`) because `l8usermanager` is armed (`/usr/lib/.liter8-usermanager` present) with a valid real `UserPersonaType=0`, `UserPersonaID=1000` (`Personal`) entry in `/private/var/keybags/persona.kb` matching `usersession.kb` uid `501`.

---

## 2. Primary Evidence

### 2.1 Live `Files.app` crash reports (`0x8BADF00D` watchdogs)

- `Files-2026-12-19-221840.ips` (`pid 1986`, `22:18:38`, `5.0s` exit watchdog, `0.024s` app CPU) and `Files-2026-12-19-221927.ips` (`pid 2519`, `22:19:26`, `10.0s` scene-update watchdog, `0.092s` app CPU).
- Both are blocked on `mach_msg2_trap` in Thread 0 (`com.apple.main-thread`):
  1. `DocumentManagerExecutables`: `DOCItemCollectionViewController._handlePrimaryAction(_:at:)` -> `DOCPreviewController.set(_:defaultIndex:)`
  2. `QuickLook`: `-[QLPreviewController reloadData]` -> `-[QLPreviewController _setCurrentPreviewItemIndex:updatePreview:animated:]` (`+0x9d484` -> `+0x9d338`)
  3. `AppIntents` (`+0x3cc4` -> `+0xde920`) -> `Foundation`: `URL.bookmarkData(options:includingResourceValuesForKeys:relativeTo:)` -> `CoreServicesInternal`: `createBookmarkWithURLAtDepth`
  4. `FileProvider`: `FPCreateBookmarkableStringFromDocumentURLWithOptions+260` -> `FileProviderOverride+0x1044` (`-[FPDaemonConnection synchronousSharedConnectionProxy] bookmarkableStringFromDocumentURL:options:completionHandler:`)
  5. `FileProvider`: `-[FPXPCAutomaticErrorProxy forwardInvocation:]+1596` -> `xpc_connection_send_message_with_reply_sync`
- In `221840`, Thread 3 (`DOCItemCollectionViewController.updateAppEntity(for:)`) and Thread 5 (`DOCHierarchyController.BrowsedState.encode(to:)`) are blocked at the exact same `FileProviderOverride+0x1044` -> `FPCreateBookmarkableStringFromDocumentURLWithOptions` synchronous XPC frame.
- Loaded Liter8/RootHide images in both reports: `lhook`, `l8hybrid27.dylib`, `roothideinit.dylib`, `libinjector.dylib`, `libroothide.dylib`, `l8files.dylib`.

### 2.2 Live read-only `fp_probe` + `idevicesyslog` capture (reproduced kill on `IMG_0589.HEIC`)

Executed an ephemeral arm64e read-only probe as `uid=501` (`mobile`) calling `FPCreateBookmarkableStringFromDocumentURLWithOptions` on an existing file in `On My iPhone/File Provider Storage/Downloads/IMG_0589.HEIC`:

- `22:46:19.082`: probe sends `bookmarkableStringFromDocumentURL:options:completionHandler:` to `com.apple.FileProvider`.
- `22:46:19.085`: `fileproviderd[1815]` logs `testing if <private> is in our 0 registered file providers: it's not` and proceeds to `Getting bookmarkable string for <private>`.
- `22:46:19.088`: `fileproviderd[1815]` activates `com.apple.FileProviderResolver.Service` and sends `itemIDForURL:allowReadOnlyLocations:reply:`.
- `22:46:19.130`: `fileproviderd[1815]` receives `XPC_ERROR_CONNECTION_INTERRUPTED`, returns `NSCocoaErrorDomain Code=4097` (`"Error while sending itemIDForURL:allowReadOnlyLocations:reply:"`, underlying `"connection to service named com.apple.FileProviderResolver.Service"`).
- `22:46:19.132`: `kernel(Sandbox)[0] <Error>: Sandbox: hook..execve() killing com.apple.FileProviderResolver.Service[pid=10895, uid=501]: (err=22) failed to assign builtin profile`.
- Cleanup verified: `.l8_fp_probe_tmp`, `ac.b64`, `fpdump.txt`, and `fpeval.txt` all absent after exit.

*(Note: `fp_probe` also printed `UM type=0..5 present=NO (EPERM)` because it lacked `com.apple.private.persona.read`; `kpersona_find_by_type` saw `type=3 -> id 99`, `type=5 -> id 1000`, and `/private/var/keybags/persona.kb` matches `usersession.kb` uid 501 `MKBUserSessionUUID` SHA-256 prefix `20e7191e`.)*

### 2.3 Binary verification (`ResolverService.xpc`, `FileProviderDaemon`, `KC22` vs `KC24`)

- `ResolverService.xpc/Info.plist`: `CFBundleIdentifier = com.apple.FileProviderResolver.Service`, `XPCService.ServiceType = Application`, `_AdditionalProperties.RunningBoard = { Managed = true, Reported = true }`.
- `ResolverService` entitlements: `platform-application = true`, `com.apple.private.sandbox.profile:embedded = fileprovider-resolver-service`, `com.apple.fileprovider.acl-read = true`, `com.apple.security.application-groups = [group.com.apple.FileProvider.LocalStorage]`, `com.apple.private.security.storage.{Mail,Messages} = true`. All linked dylibs exist in `24B156`.
- `FileProviderOverride+0x1044` (`vmaddr 0x24cb3b040`): invokes `bookmarkableStringFromDocumentURL:options:completionHandler:` on `synchronousSharedConnectionProxy`.
- `FileProviderDaemon`: `-[FPDXPCServicer bookmarkableStringFromDocumentURL:options:completionHandler:]` (`0x1d654a65c`) forwards to `extendBookmarkForFileURL:toConsumerID:options:completionHandler:` (`0x1d654a700`), which checks `domain` (`FPDAccessRight`, `0x1d652fb70`), then on `canResolveURL:` (`0x1d654a918`) calls `resolver` `itemIDForURL:allowReadOnlyLocations:reply:` (`0x1d654a9ac`).
- Builtin profile string presence:
  - `fileprovider-resolver-service`: **MISSING** in `22H390`, **present** in `24B156` `kc24.bin` (`0xa1e022`, adjacent to other new `24B156` profile strings such as `extension-point-audio-unit-spatial` and `extension-point-head-tracking-accessory`).
  - `temporary-sandbox`: **present** in `22H390` (`0x8212ea`).
- `22H390` `Sandbox.kext` site (verified via `LC_FILESET_ENTRY` `com.apple.security.sandbox`, `__TEXT_EXEC` `va 0xfffffff009f752b0`, `fileoff 0x2f712b0`):
  - `fileoff 0x2f8e140`: `ldr x24, [x22, #0x18]` (aux parameter passed to `instantiate_builtin_profile`)
  - `fileoff 0x2f8e144`: `bl 0x2f9ab64` (`sb_lookup_builtin_profile(x0 = req->profile_name)` — BST search comparing `x0` against `[node+0xa8]`, increments refcount, returns `NULL` on miss)
  - `fileoff 0x2f8e148`: `cbz x0, 0x2f8e1b0` (`0x2f8e1b0: mov w24, #22`)
  - `fileoff 0x2f8e14c..0x2f8e15c`: `mov x23, x0; add x0, sp, #0x20; mov x1, x23; mov x2, x24; bl 0x2f938cc` (`instantiate_builtin_profile(&out_sb, coll, aux)` -> `w24 = 0` or error)
  - `fileoff 0x2f8e160..0x2f8e168`: `mov x24, x0; mov x0, x23; bl 0x2f8dc0c` (release `coll`)
  - `fileoff 0x2f8e16c`: `cbnz w24, 0x2f8e1b4` -> stores `"failed to assign builtin profile"` (`fileoff 0x912856`) and returns `w24` (`22` / `EINVAL`) -> `hook..execve()` kills the process.

### 2.4 Secondary observations & gaps

1. **`fileproviderd[1815]` reports `0 providers`:** `fileproviderctl dump -l` returned in `<0.5s` with `0 providers` (`3 apps monitored: Fitness, Preview, notes.3u`; `Domains cache: + com.apple.FileProvider.LocalStorage`; `taskinfo`: `5.14 MiB`, `3 fds`, `STARTED 21:19:19`, `runs = 3`, `last exit = JETSAM_REASON_MEMORY_LONGIDLE_EXIT`). In `24B156`, `LocalStorageFileProvider.appex` was removed (present in `22H390`, absent in `24B156`) and replaced by `LocalStorageStubDomainEnabled = True` (`"Stubbed Local Storage"`, `"FPFS_SHOULD_NOT_BE_USED"` in `.domainscache.plist`) + `ResolverService.xpc`. Why `iCloudDriveFileProvider`, `PhotosFileProvider`, and `SMBClientProvider` are also absent from `0 providers` is unverified (`brctl status` shows iCloud Drive logged out; `PhotosFileProvider` string is absent in `kc24.bin`). `fileproviderctl evaluate .../IMG_0589.HEIC` also returned `-1005` (`No item for URL`).
2. **Stale `l8files.plist` copy in `payload-roothide`:** Live `<jbroot>/usr/lib/TweakInject/l8files.plist` (`Dec 19 19:36`) and `device/filesfix/l8files.plist` have only `com.apple.mobilesafari` and `com.apple.DocumentsApp` in `Bundles`, whereas `device/payload-roothide/tweaks/TweakInject/l8files.plist` (`Dec 19 07:20`) still retains the 5 removed framework bundle IDs (`com.apple.FileProvider`, `com.apple.CloudDocs`, `com.apple.DocumentManagerCore`, `com.apple.BrowserEngineKit`, `com.apple.CloudKitDaemon`).
3. **Unverified sub-detail:** Why unentitled `fp_probe` received `Code=4097` in `~48 ms` while `Files.app` blocked in `mach_msg2_trap` for `5.0s` / `10.0s` (`0x8BADF00D`). Plausible causes include RunningBoard/launchd respawn throttling under 3 concurrent `bookmarkableStringFromDocumentURL:` calls (`Files` Threads 0/3/5), or a different `options`/security-scoped URL branch. Also, once `ResolverService` survives `execve()`, whether `QuickLookUIExtension.appex` / `Preview.app` hits a secondary rendering or provider issue remains unverified (device screen was locked during Phase 1).
4. **Additional `24B156` profiles missing from `22H390`:** Adjacent strings in `kc24.bin` suggest other new `24B156` builtin profiles (e.g. `extension-point-audio-unit-spatial`, `extension-point-head-tracking-accessory`) will hit the exact same `err=22` kill path in `Sandbox.kext`.

---

## 3. Proper Long-Term Fix Design (Owning Layer: Kernel `Sandbox.kext` Hybrid Resolver)

Do **not** hack `Files.app`, `QuickLook`, or `l8files.dylib`, and do **not** strip `com.apple.private.sandbox.profile:embedded` from Apple's signed `ResolverService`. Fix the kernel/userland mismatch at its owning layer:

1. **New semantic resolver `KernelHybridSandboxBuiltinProfileResolver.swift`** (wired into the hybrid plan in `KernelPlanResolvers.swift`, keeping `KernelHybridSandboxResolver` fixture compatibility explicit):
   - Anchor semantically on `"failed to assign builtin profile"` xref in `com.apple.security.sandbox` `__TEXT_EXEC` (`22H390`: `0x2f8e1b4`) and verify the exact surrounding builtin-profile lookup stanza:
     - `ldr x24, [x22, #imm]` -> `bl <sb_lookup_builtin_profile>` (`22H390`: `0x2f8e144`) -> `cbz x0, <mov_einval>` -> `mov x23, x0` -> `add x0, sp, #imm` -> `mov x1, x23` -> `mov x2, x24` -> `bl <instantiate_builtin_profile>` -> `mov x24, x0` -> `mov x0, x23` -> `bl <release>` -> `cbnz w24, <fail_msg>`.
   - Also anchor uniquely on the `"temporary-sandbox\0"` NUL-terminated string inside the kernel image (verify it exists before emitting any shim; fail closed if missing or ambiguous).
   - **Never change behavior for profiles that exist in `22H390`.** Replace the `bl <sb_lookup_builtin_profile>` at `0x2f8e144` (±128 MB range; `cbz` only has ±1 MB) with a `bl` to a 9-word PAC-symmetric trampoline in the `com.apple.kernel.__TEXT_EXEC,__text` zero-padding cave (strictly disjoint from `KernelHybridSysctlResolver` and `KernelHybridIOMFBResolver`):
     - `pacibsp; stp x29, x30, [sp, #-0x10]!`
     - `bl <sb_lookup_builtin_profile>` (preserves exact lookup for all existing `22H390` profiles)
     - `cbnz x0, +16` (hit -> return immediately)
     - `adrp/add x0, "temporary-sandbox"`
     - `bl <sb_lookup_builtin_profile>` (miss -> retry with `"temporary-sandbox"`; returns `NULL` -> `w24 = 22` fail closed if that also fails)
     - `ldp x29, x30, [sp], #0x10; retab`
   - *(Phase 2 refinement: disassembling `0x2f9ab64` and `0x2f938cc` corrected the initial Phase 1 hypothesis of patching `cbnz w24` at `0x2f8e16c`; `0x2f8e144` is the actual BST name lookup site.)*
   - Because `KernelHybridSandboxResolver` already forces `eval` to `SB_ALLOW` while `KernelHybridPrivGrantResolver` keeps `mpo_priv_grant` entitlement-checked, falling back missing `24B156` builtin profiles to the real `"temporary-sandbox"` profile gives `ResolverService` (and any other new `24B156` XPC service) a valid non-NULL `sandbox` struct without weakening profiles that exist in `22H390`.
2. **Sync stale `l8files.plist` copy:** Align `device/payload-roothide/tweaks/TweakInject/l8files.plist` with `device/filesfix/l8files.plist` so fresh RootHide installs do not reintroduce the 5 removed framework bundle IDs.
3. **Post-fix check for secondary gap:** After booting with the `Sandbox.kext` builtin-profile fallback, re-test tapping a file in `Files.app` (HEIC, PDF, text, ZIP) and running `fileproviderctl dump -l` / `evaluate` + `idevicesyslog` to verify: (a) `ResolverService` survives `execve()` with zero `err=22` kills, (b) `Files` opens files without `0x8BADF00D`, (c) whether `QuickLookUIExtension` renders cleanly, and (d) whether `0 providers` affects `Files` or `iCloudDrive`/`PhotosFileProvider`.

---

## 4. Exact Files to Edit in Phase 2 (Including Fresh-Install Integration)

| File | Change |
| --- | --- |
| `Sources/Liter8Core/Resolvers/Kernel/KernelHybridSandboxBuiltinProfileResolver.swift` (new) | Semantic resolver adding the missing-builtin-profile -> `"temporary-sandbox"` fallback trampoline in `Sandbox.kext` (strict uniqueness, pre-image, idempotency, fail-closed guards; no hardcoded offsets) |
| `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` | Wire `KernelHybridSandboxBuiltinProfileResolver` into the hybrid kernel plan |
| `Sources/Liter8Core/Patching/FixtureManifest.swift` & `Sources/Liter8CLI/Support.swift` | Register resolver name for CLI `resolve`/`apply`/`verify` and fixture verification |
| `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSandboxBuiltinProfileResolverTests.swift` (new) | Synthetic unit tests (clean match, idempotency, missing/duplicate anchors, missing `"temporary-sandbox"`, wrong pre-image, branch out-of-range) |
| `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` | Update hybrid kernel fixture coverage once verified against `22H390` |
| `device/payload-roothide/tweaks/TweakInject/l8files.plist` | Sync with narrowed `device/filesfix/l8files.plist` (fresh-install parity) |
| `fixtures/...` (if hybrid fixture manifest pins record count/hash) | Update only after `make test-fixtures` / `make test-e2e` pass |

*(Fresh-install integration is automatic once wired into `KernelPlanResolvers.swift` hybrid plan, since `boot-hybrid-sep` and `normal-hybrid-sep` kernel builds both consume it.)*
