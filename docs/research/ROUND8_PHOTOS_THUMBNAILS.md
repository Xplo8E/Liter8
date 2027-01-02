# Round 8: Photos black thumbnails after lock/unlock, all-black wallpaper photo picker

Date: 2026-12-20
Target: iPhone XS Max (`iPhone11,6`, A12 `T8020`), iOS 27 userland on `18.7.12` (`22H390`) base,
RootHide jbroot layout, read-only root SSH.
Scope: read-only investigation. No device writes, no daemon restarts, no code changes.

---

## 1. Summary

The `.ithmb` thumbnail stores and the photo library are healthy. The failing layer is
**GPU work submission**: every process that draws photo content is being refused GPU work
with `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted` (0x6), because
`runningboardd` cannot apply any non-`Deny` GPU role on this kernel.

- `runningboardd` sets GPU roles through the XNU Darwin-background role API. On this
  `22H390` kernel only role `2` (`"Denys"`) is ever accepted; every request for
  `"Backgrounds"` (3), `"UserInteractives"` (6) and `"UserInteractiveFocals"` (7) fails
  with `EINVAL`.
- The consequence is that processes keep their default deny state, so Metal command
  buffers submitted from them are aborted. The same failure hits `Photos`, `PhotosPicker`,
  `PhotosPosterProvider`, `MercuryPosterExtension`, `WidgetRenderer_Default`, `Preferences`
  and games, so it is one shared defect, not a Photos bug.
- The wallpaper picker is the worst case because it is an extension host rendering inside
  `PhotosPicker`, so its first draw is entirely refused.

Confirmed healthy on the same boot: thumbnail files (`3324.ithmb` 1020 sampled slots, 0
fully zero), `Photos.sqlite` thumbnails (0 assets with a NULL/negative thumbnail index),
`assetsd` (`runs = 2`, running), Metal device/queue creation, and the `IOSurfaceShared`
stride fix from Round 6.

## 2. Live evidence

### 2.1 Processes serving thumbnails and wallpaper

| Job | State | Notes |
| --- | --- | --- |
| `com.apple.assetsd` (pid 951) | running, `runs = 2` | last exit reason `JETSAM_REASON_MEMORY_LONGIDLE_EXIT`, not a crash |
| `com.apple.mediaanalysisd` (pid 1003) | running | same jetsam idle exit |
| `com.apple.photoanalysisd` (pid 20116) | running, `runs = 4` | same jetsam idle exit |
| `com.apple.quicklook.ThumbnailsAgent` (pid 17224) | running | `launchctl list` shows `-9` (SIGKILL) as the previous exit, i.e. idle-jetsam kills |
| `com.apple.PosterBoard` | not running, `runs = 5` | `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` |
| `com.apple.photolibraryd` | **no such job** | `assetsd` hosts the library service here (`COM.apple.assetsd.plist` references `com.apple.photolibraryd.limiter…`); no separate daemon is missing |
| `MercuryPosterExtension` (pid 421) | running | wallpaper extension; opened an `AGXAccelerator` user client |
| `backboardd` (pid 72), `SpringBoard` (pid 373) | running | RenderServer / compositor |

No crash of `assetsd`, `mediaanalysisd`, `photoanalysisd`, `Photos` or `PhotosPicker` exists
on the current boot (see 2.3).

### 2.2 GPU role application fails (root of the aborts)

`runningboardd` logs (system log, current boot):

```text
runningboardd[…] 1511 Error setting Darwin GPU to "Backgrounds" (3): Invalid argument
runningboardd[…] 1511 Error setting Darwin GPU to "UserInteractiveFocals" (7): Invalid argument
```

Whole log store (both boots present in the store) tallied:

| request | result |
| --- | --- |
| `"Denys"` (2) | 1490 success |
| `"Backgrounds"` (3) | 948 `EINVAL` |
| `"UserInteractiveFocals"` (7) | 468 `EINVAL` |
| `"UserInteractives"` (6) | 301 `EINVAL` |

No `pid+role` pair ever succeeds after failing (762 pairs, 0 mixed). The accepted role set
is therefore a fixed kernel-side property, not a race.

Immediately before every abort burst in a Photos client there is a failed role request for
the same process, for example at 09:25:27:

```text
09:25:27.257 E runningboardd  1095 Error setting Darwin GPU to "Backgrounds" (3): Invalid argument
09:25:27.267 E runningboardd  1095 Error setting Darwin GPU to "UserInteractiveFocals" (7): Invalid argument
09:25:27.647 E Photos[1095] (Metal) Execution of the command buffer was aborted … (00000006:kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted)
```

Correlation over the store: of 121 abort bursts, 81 are preceded within 2 s by a failed role
request; the remaining 39 are continuation of a burst whose deny state was never lifted
(only 1 burst follows a successful role set).

### 2.2.1 Which kernel side is involved

- `22H390` kernel has `com.apple.private.kernel.setpriority-darwin-role`;
  `24B156` additionally has `com.apple.private.set-gpu-role`
  (`IOGPUFamily` key). The `22H390` kernel does not advertise the iOS 27 GPU-role
  entitlement, matching the observed `EINVAL`.
- `AGXAcceleratorG11P_B0` is loaded and matched (`gpu,t8020`, `gpu_gen=11`), and has user
  clients from `backboardd`, `runningboardd`, `SpringBoard`, `MercuryPosterExt`,
  `assetsd`, `mediaanalysisd`, `Photos`, `PhotosPosterProv` and others. The GPU device
  itself is up; only the per-process work-submission role is refused.

### 2.3 Abort distribution (current boot, 08:00-16:44)

| process | aborts | role events seen for it |
| --- | --- | --- |
| `kgvn` (game, 3 pids) | 3211 | only `EINVAL` + 2 `Denys` |
| `Photos` (8 pids) | 482 | `EINVAL` role requests + occasional `Denys` |
| `PhotosPicker` (3 pids) | 464 | `EINVAL` + `Denys` |
| `WidgetRenderer_Default` | 377 | `EINVAL` + `Denys` |
| `MercuryPosterExtension` | 260 | `EINVAL` + `Denys` |
| `Preferences` | 233 | `EINVAL` + `Denys` |
| `PhotosPosterProvider` | 14 | `EINVAL` |

Aborts also occur inside processes that are *foreground* (`UILocked: 0` at the moment of
abort for 482/482 `Photos`, 377/377 `WidgetRenderer_Default`, 462/464 `PhotosPicker`),
so the deny state is not simply "app is in the background".

Lock/unlock correlation (173 `UILocked` transitions in the store):

| relation | count |
| --- | --- |
| abort within 5 s after a transition **to unlocked** | 1292 |
| abort within 5 s before a transition **to locked** | 782 |

The abort storms cluster around lock/unlock: `Photos` aborted 147 times in 8 s at
09:25:27 and 122 times at 09:39:11, both right after unlock.

### 2.4 Thumbnail storage and library are healthy

- `/var/mobile/Media/PhotoData/Thumbnails/3324.ithmb` (161,798,400 B, `Square124_ASTC`):
  1020 sampled 15,900-byte slots, **0 fully zero**. Same for `3307`/`4531` earlier.
- `Photos.sqlite` (203,149,312 B) and its `-wal` are being actively written (16:06 today),
  so `assetsd` is serving the library.
- `assetsd` logged `All indexes (count = 10139) … library type: PLWellKnownPhotoLibraryIdentifierSystem`
  and `Handle thumbnail rebuild request … completed` twice, normally.
- `PhotosPicker` fetched real thumbnails while foreground: `Fetching thumbnail image data …`
  followed by `Fetched thumbnail image of size {480, 360}. (JPEG file size: 44266 bytes)`.
- `PLPhotosAccessAllowedResult result is 0` and `authentication type as Passcode` are the
  normal pre-auth values, not an error (see `ROUND8_PHOTOS_AUTH.md`).

### 2.5 Other errors seen in the same windows (not the abort cause)

- `backboardd`: 859× `Metal failed to load render pipeline … Unable to find function "<name>" in binary archives`
  (`sdk=24B107`), i.e. `QuartzCore` pipelines missing for this GPU. `PosterBoard` 66×,
  `com.apple.WebKit.GPU` 156×.
- `MercuryPosterExtension`/`PosterBoard`/`PhotosPosterProvider`: `unable to find applegpu_g11p slice
  or a compatible one in binary archive` (also 2× in `Photos`).
- kernel `IOGPUFamily`: 602× `trying to get apparently bogus resource handle 0`.
- kernel `memorystatus`: `memorystatus_update_jetsam_snapshot_entry_locked: failed to update …`.
- `PosterBoard`: `Failed to migrate to Version 61 from 59` then
  `wallpaperPublisherDidReceiveObserverConnection: could not initialize data store`.
- `sqlite`: `volume does not support data protection, stripping SQLITE_OPEN_FILEPROTECTION_* flags`
  (expected: the Data volume is unencrypted `pc=0`).

## 3. Where the logs live (important for later rounds)

On this device the default crash directory is empty, and everything real is elsewhere:

| Path | Contents |
| --- | --- |
| `/private/var/db/diagnostics` (1.1 GB `Persist`/`HighVolume`/`Signpost`/`Special` + `timesync`) | full unified log. Readable offline with `log show -D <copied dir>` after copying `timesync` and `version.plist`; individual `.tracev3` files older than the newest 2-3 refuse to open alone, and the `HighVolume` files are empty |
| `/private/var/db/uuidtext` (463 MB) | string/symbol tables for the log |
| `/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports` | **672 real `.ips` crash reports**. `Photos-2026-12-19-173923`, `PosterBoard-*` (last 18:02:56), `backboardd-*`, `MTLCompilerService-*`, `cvmtl_one-*`, `mediaanalysisd-*` |
| `/private/var/logs` | `lockdownd.log`, `usermanagerd.log.0`, `CrashReporter/` (empty), `AppleSupport/` |
| `/private/var/mobile/Library/Logs/CrashReporter` | only `SiriSearchFeedback-*.ips`; `DiagnosticLogs`/`Retired`/`Assistant` empty |

No `Photos`, `PhotosPicker` or `PosterBoard` crash exists after 2026-12-19 18:02, which
matches the aborts being non-fatal command-buffer errors rather than crashes.

## 4. Candidate root causes (ranked)

### C1 (most likely): `22H390` kernel cannot apply iOS 27 GPU work-submission roles

- Evidence: only `Denys` succeeds; 1717 `EINVAL` role requests; aborts follow failed role
  requests; `22H390` lacks `com.apple.private.set-gpu-role` that `24B156` has; aborts are
  exactly `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted`.
- Why it explains both symptoms: every Metal submit from a process without a granted role is
  aborted, so freshly drawn thumbnails are discarded. Scrolling regenerates them while the
  app is momentarily granted (`Denys`) and lock/unlock resets the role again.
- Discriminating test: after the role path is fixed (or on a boot where a role other than
  `Denys` is accepted), re-check `r6_nil_tex_probe2`-style probes plus a live
  `Photos`/`PhotosPicker` capture for aborts. A cheap host-side check first: compare
  `_setpriority` / role handling in the `22H390` kernel against `24B156` (see §5).

### C2: `QuartzCore`/Metal pipelines have no A12 slice, so draws fail before submission

- Evidence: 859 pipeline failures in `backboardd`, `applegpu_g11p` slice misses in
  `MercuryPosterExtension`, `PosterBoard`, `PhotosPosterProvider`, 2 in `Photos`.
- Why it is second: these failures are logged as `F` but the processes keep running, and the
  aborts in `Photos`/`PhotosPicker` carry the *background permission* code, not a pipeline
  error. However a missing pipeline can leave a nil texture, which then fails on submit.
- Discriminating test: count `Unable to find function` lines per process in the same
  second as an abort. If every abort is preceded by a pipeline failure, C2 is the upstream
  cause and C1 is the mechanism.

### C3: `DataSource`/keybag protection class

- Evidence: `SQLITE_OPEN_FILEPROTECTION_*` stripped everywhere, `PosterBoard` datastore init
  failure, `MKBDeviceLockAssertion` failures (`EINVAL` 22) in `SpringBoard`.
- Why it is lower: thumbnails are readable by `assetsd` and the picker fetches real JPEG
  data, so protected-data access is not what breaks the draw.

### C4: thumbnail cache invalidation on lock

- Evidence *against*: `3324.ithmb` slots are non-zero, `Photos.sqlite` has no NULL thumbnail
  indexes, and `PhotosPicker` fetches 480x360 JPEGs successfully.
- Discriminating test: while locked, dump the `PXGTextureAtlas` contents from a running
  `PhotosPicker` (needs a debug entitlement) and check whether uploaded texels are non-zero.

## 5. Proper long-term fix

The fix belongs in the kernel hybrid layer, not in a Photos tweak:

1. **Measure first.** Disassemble the `22H390` `_setpriority`/`proc_set_darwin_role`
   path and the `24B156` equivalent (both kernelcaches are already available locally in
   `fixtures`/operator tree) and check the accepted role range. The live symptom implies
   `22H390` accepts only `PRIO_DARWIN_ROLE_DENY` or treats any non-zero role as `EINVAL`
   for this caller.
2. **Add a semantic resolver** alongside the existing hybrid resolvers
   (`Sources/Liter8Core/Resolvers/Kernel/`), e.g. `KernelHybridGPURoleResolver.swift`,
   that locates the role validation in `_setpriority` by structure (syscall switch on
   `PRIO_DARWIN_*` + role compare) and widens it the way `24B156` does, with a
   `PatchRecord` per site and fail-closed uniqueness checks.
3. **Wire it** into `KernelPlanResolvers.swift`, `Sources/Liter8CLI/Support.swift`,
   `PatchCommands.swift`, and bump `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`
   record counts.
4. **Do not** patch `runningboardd`: it is stock `24B156` and its requests are correct; the
   rejection comes from the kernel.
5. If the kernel path turns out to be an unusable iOS 18 vs 27 structural difference,
   the fallback is an `IOGPU` shim that ignores the background check for entitled
   processes, which is a weaker fix (weakens a guard) and must be treated as such.

## 6. Verification plan (after any fix)

1. `runningboardd` role requests for `Backgrounds`/`UserInteractives`/`UserInteractiveFocals`
   return success (no `Error setting Darwin GPU`).
2. Zero `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted` aborts while
   scrolling Photos and opening Wallpaper -> Photos.
3. Photos library grid thumbnails stay visible across lock/unlock; wallpaper picker shows
   real images.
4. Re-check the Round 6 `IOSurface` probes (`nNil=0 nTiled=0 nNoCast=0`) to confirm no
   regression.

## 7. What could not be verified

- Which exact kernel function rejects the role (needs the `22H390`/`24B156` kernel disassembly
  pass described in §5).
- Whether the wallpaper picker's black grid is purely the abort, or also the `applegpu_g11p`
  pipeline miss. Needs a live capture while both are fixed independently.
- The thumbnail regeneration path inside `Photos` itself: no probe can run in its sandbox
  from an unentitled shell.
