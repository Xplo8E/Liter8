# Round 10: Photos black thumbnails after lock/unlock, all-black wallpaper photo picker

Date: 2026-12-21/22
Target: iPhone XS Max (`iPhone11,6`/`d331pap`, A12 `T8020`), `24B156` userland on `22H390` XNU,
running the `2,105`-record `boot-hybrid-sep` kernel built from `630ba94`.
Repo: `/Users/tretrauit/Documents/code/Liter8` at `630ba94`.
Scope: read-only. No device writes, no reboots, no daemon restarts, no code changes.
Exactly one repo file written (this report).

---

## 1. Verdict

1. **Photos' black thumbnails are not a GPU failure on this boot.** The live log shows the
   photo library serving thumbnails from local `.ithmb` thumbnail files and the failures it
   does report are Cloud Photo Library download failures
   (`CloudPhotoLibraryErrorDomain 81`, `"Failed to download JPEGMedium (System conditions
   no longer appropriate.)"`, underlying `CKErrorDomain 4`), not Metal/`IOSurface`/GPU
   errors. `live-read-only`.
2. **No `BackgroundExecutionNotPermitted` event, no `MTLReportFailure`, no
   `IOGPU`/`IOSurface`/purgeable-mapping error appears in a 25-second full log capture, nor
   in targeted `backboardd`, `SpringBoard`, `Photos` and `MTLCompilerService` captures.**
   `live-read-only`.
3. **`runningboardd` role application is working on this boot**, including the roles the
   Round 8 note called failing: `Set Darwin GPU to "UserInteractiveFocals" (7)`,
   `"Backgrounds" (3)`, `"Denys" (2)` all succeed, and the only failures are
   `Result 45 ... Operation not supported, falling back to setting priority` for
   `UserInitiated`/`None` on non-UI extensions. `live-read-only`.
4. **`applegpu_g11p` shader slices are missing, and this is the only GPU defect observed
   live.** `backboardd` logs `Metal failed to load render pipeline ... Unable to find
   function "<name>" (render pipeline) in binary archives` for four pipelines; the
   `MTLCompilerService` compiles them successfully but the archive lookup fails.
   `live-read-only`.
5. **`IOGPUFamily` is not loaded on this device at all** (0 registry nodes, 0 bundle-id
   matches), so `IOGPUFamily 104.6.4` vs `162.16.1` cannot be the cause of either symptom
   in its `copyMappings`/`setPurgeable`/`IOGPUVirtualMemory` form. `live-read-only`.
6. **The booted kernel's `IOGPUFamily` is `104.6.4.0.0`** (extracted from the boot set,
   `LC_SOURCE_VERSION 104.6.4.0.0`, no `IOGPUVirtualMemory`/`copyMappings`/
   `set_resource_purgeable` strings), so the "paging/purgeable methods" hypothesis is
   excluded by the kernel actually in use. `exact-firmware`.
7. **The `IOSurfaceAllowsPixelSizeCasting` store site is now located semantically** in
   `IOSurface` `parse_properties()`: it is the bit stored to `IOSurfaceClient+0x2c` from
   `[client+0x3b8]` bit 16, which is set from the `IOSurfacePixelSizeCastingAllowed`
   property. The `IOGPU.framework` read is the guard
   `bytesPerRow == IOSurfaceGetBytesPerRow() || IOSurfaceAllowsPixelSizeCasting()`.
   `exact-firmware` + `static`.
8. **The wallpaper-picker black is a PosterBoard data-store failure, not GPU.**
   `PosterBoard` logs `Failed to migrate to Version 61 from 59` and
   `wallpaperPublisherDidReceiveObserverConnection: could not initialize data store`, and
   `MercuryPosterExtension` only logs renderer memory-reclamation. `live-read-only`.
9. **Long-term fix design:** for the shader-archive failures, an `AGXCompilerCore` archive
   resolution fix in the AGXMetal donor bundle (plus a regression test on the archive
   lookup path); for the pixel-format mismatch, a checked `IOSurface` property policy
   resolver, not a forced bit; for the picker, a PosterBoard data-store migration
   verification in `device/`. Details in §9. `unverified-hardware` for the UI effects.

---

## 2. Evidence classes

| Class | Used for |
| --- | --- |
| **static** | `IOSurface` kext disassembly (`parse_properties`, the pixel-size-casting predicate), `IOGPU.framework` mapping-command path (`24B156` DSC), string-table diffs |
| **host** | `liter8 resolve kernel boot-hybrid-sep` on the pristine `22H390` kernelcache (2,105 records, matches the boot plan), scripted log parsing of captures |
| **exact-firmware** | The boot-set `Kernelcache.im4p` (`c24271b8…6341578`) and its extracted `IOGPUFamily` `104.6.4.0.0` / `IOSurface` `372.5.2.0.0`; the `24B156` IPSW kernelcache |
| **live-read-only** | `tools/sshdev` / `tools/logdev` captures, `ioreg`, `ps`, `launchctl`, `vm_stat`, `sysctl`, mount/rootfs listings |
| **unverified-hardware** | Whether any of the above is what the user sees as black thumbnails / black picker |

Nothing on the device was modified. The only write anywhere was `cat` of two existing
`AGXMetalA12` files into `/tmp` on the host for offline string analysis.

---

## 3. Environment actually exercised

| Item | Value | Class |
| --- | --- | --- |
| Device | `iPhone11,6`, target-type `D331p`, `AGXAcceleratorG11P_B0`, `gpu,t8020`, `gpu_gen=11`, `usc_gen=2` | live-read-only |
| Kernel | `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, `kern.osversion 24B156` | live-read-only |
| Uptime at start | 8 minutes (`kern.boottime` Mon Dec 21 21:23:47 2026) | live-read-only |
| Boot plan | `Ramdisk/liter8-boot.json`: `kernelPlan boot-hybrid-sep`, `mode normal`, `profileID iphone11,6-d331pap-22H390`, `withSep true`, `hybridIos27 true` | live-read-only |
| Boot kernel | `Kernelcache.im4p` `sha256 c24271b8…6341578`, 18,962,776 B | exact-firmware |
| Booted `IOGPUFamily` | `LC_SOURCE_VERSION 104.6.4.0.0`, UUID `86447E36-…` | exact-firmware |
| Booted `IOSurface` | `LC_SOURCE_VERSION 372.5.2.0.0`, UUID `6C6A5020-…` | exact-firmware |
| `24B156` `IOGPUFamily` | `162.16.1.0.0` | exact-firmware |
| `24B156` `IOSurface` | `403.1.0.0.0`, UUID `9FC09F93-…` | exact-firmware |
| `AGXG11P` (booted) | `LC_SOURCE_VERSION 328.5.0.0.0`, UUID `dd2c3851-…`, `IOSourceVersion 328.5` | exact-firmware + live-read-only |
| `AGXG12P` (`24B156`) | `LC_SOURCE_VERSION 320.72.0.0.0` | exact-firmware |

Plan cross-check (host): `.build/release/liter8 resolve kernel boot-hybrid-sep
<pristine 22H390 kernelcache> --json` exits 0 with **2,105** records, matching the booted
plan. Record families include `hybrid-iosurface-transaction 678`, `hybrid-iosurface 85`,
`hybrid-iosurface-shared 77`, `hybrid-iogpu 50`.

---

## 4. Live diagnostics

Method: `tools/logdev` (device `/private/var/root/oslog` streaming) with `timeout`, plus
`tools/sshdev` read-only commands. No log-archive `log show` is available: the device has no
`/var/db/diagnostics` or `/var/db/uuidtext` store, and no `.ips` reports exist on the device
(no `CrashReporter`/`DiagnosticReports` directory). `tools/logdev` usage was checked first
(`--info|--debug`, `-p PID|name`, `--noLevelInfo`).

### 4.1 What is running

| Process | State |
| --- | --- |
| `backboardd` | pid 72, 2 GPU user clients |
| `runningboardd` | pid 35, 1 GPU user client |
| `SpringBoard` | pid 4039, 1 |
| `PosterBoard` | pid 4046/42538 (`launchctl` shows `-9`, i.e. last exited with SIGKILL), 0 GPU clients |
| `MercuryPosterExtension` | pid 4051, 1 |
| `PhotosReliveWidget` | pid 4094/27250, 1 |
| `assetsd` | pid 290, 1 |
| `Photos` | pid 4226 then 26776, **0 GPU user clients** |
| `PhotosPicker`, `PhotosPosterProvider`, `RenderServer` | not running / not present |

`AGXAcceleratorG11P_B0` has 13 `AGXDeviceUserClient` children (down from 23 in Round 9's
snapshot; clients churn as apps exit). `IOGPUDeviceUserClient` and
`IOGPUMemoryInfoUserClient` exist in the registry (Round 9's snapshot also showed 1 of
each), but `ioreg -c <class>` matching for those two classes returns unrelated root nodes,
so their owner cannot be re-derived by that query; the AGX node remains the reliable
enumeration point.

### 4.2 GPU/Metal lines in a 25 s full capture (`/tmp/r10_full.log`, 20,684 lines)

| Pattern | Count |
| --- | --- |
| `Metal failed to load render pipeline` | 8 (all `backboardd[72]`) |
| `Unable to find function "…" (render pipeline) in binary archives` | 8 |
| `BackgroundExecution` / `Insufficient Permission` / `MTLReportFailure` / `InvalidResource` / `ProtectionViolation` | 0 |
| `setPurgeable` / `IOGPUVirtualMemory` / `copyMappings` / `updateMappings` | 0 |
| `applegpu` / `IOGPUFamily` | 0 |

The eight failures are four pipelines, each reported twice:

```text
pipeline=Pw30rBsovXmw_TcimA3S1Xhfcu_Isup  Unable to find function "TcimA3S1Xhfcu_Isup"
pipeline=Pw30rXmw_TcimA3S1Xhfcu_Isup     Unable to find function "TcimA3S1Xhfcu_Isup"
pipeline=Pw30rXmw_TcmaA3LlnXhfcx         Unable to find function "TcmaA3LlnXhfcx"
pipeline=Pw40aXm_TcimA2Xhfcx_Isup        Unable to find function "TcimA2Xhfcx_Isup"
```

Every one is preceded by an `MTLCompilerService[175]` line
`Compilation SUCCESS (ParentProcessName=backboardd_72)`, i.e. the shader **compiles** and the
failure is purely the **binary-archive lookup**, with `sdk=24B107` and the archive key built
from `air-nt` / `air-nt plugin` / `metal framework` hashes. Earlier captures also showed
`TcimA3Xhfcx_Ired`, `TimgA3Xhfcx_Iara` and `TimgBvcmA3Xhfcx_Ired` failing the same way.
`MTLCompilerService` processes exist (175, 256, 4050, 4128, 4202, 4730, 5041).

### 4.3 `runningboardd` role results in the same window

| Line | Count |
| --- | --- |
| `Set Darwin GPU to "Denys" (2)` (ok) | 24 |
| `Set Darwin GPU to "Backgrounds" (3)` (ok) | 5 |
| `Set Darwin GPU to "UserInteractiveFocals" (7)` (ok) | 1 |
| `Result 45 setting darwin role to None: Operation not supported, falling back to setting priority` | 11 |
| `Result 45 setting darwin role to NonUserInteractive: …` | 4 |
| `Result 45 setting darwin role to LaunchTAL: …` | 3 |
| `Result 45 setting darwin role to UserInteractiveNonFocal / Background / UserInteractive` | 2 / 2 / 1 |
| `Ignoring GPU update because this process is not GPU managed` | 92 |
| `Ignoring role changes because this process is not role managed` | 74 |

The "not GPU managed" lines are `osservice<…>` system daemons (`nsurlsessiond`,
`SpringBoard`, `itunesstored`, `bluetoothd`, `mediaremoted`, `chronod`, `nearbyd`,
`locationd`, `mobileassetd`, …), which is expected for non-UI services. `Result 45`
(`EOPNOTSUPP`) is reported only for extension/daemon identities and the code falls back to
priority. No `Error setting Darwin GPU to …` line appears. This contradicts Round 8's
`1717 EINVAL` tally, which is now absent (`live-read-only`, current boot).

### 4.4 `IOGPUFamily` is not loaded

- `ioreg -l | grep -c IOGPUFamily` → `0`
- Registry bundle ids matching `com.apple.iokit.IOGPU*` → none
- The booted kernel contains `com.apple.iokit.IOGPUFamily` `104.6.4.0.0` (extracted), and the
  GPU kexts present in the registry are `com.apple.AGXG11P`,
  `com.apple.AGXFirmwareKextG11PRTBuddy`, `com.apple.iokit.IOSurface`.

Consequence: `IOGPU.framework` (from the `24B156` DSC) talks to `AGXG11P` and `IOSurface`
directly; the `IOGPUFamily` generation gap is not on the live code path for this device.

### 4.5 Photos: what the black thumbnails actually are

- `assetsd[290]` served 344 resource requests successfully and 382 failed in the capture.
- 492 downloads of `CPL resource type: JPEGMedium`, 213 `Original`, 18 `JPEGFull`, 2
  `JPEGLarge`, 1 `JPEGThumbnail`.
- 347 failures are `NSCocoaErrorDomain 3072` (`"Đã hủy thao tác."`, operation cancelled) and
  35 are `CloudPhotoLibraryErrorDomain 81 "Failed to download JPEGMedium (System conditions
  no longer appropriate.)"` with underlying `CKErrorDomain 4`.
- Local thumbnails exist: `/private/var/mobile/Media/PhotoData/Thumbnails` holds
  `3307/3324/4531.ithmb` (16 MB / 162 MB / 147 MB, mtime 23:11) plus 10,182 files under
  `Thumbnails/V2`, and `DCIM/100APPLE` has 18 local media files.

So the "black thumbnails" evidence is: iCloud Photo Library resources that could not be
downloaded (network/account condition), while the local thumbnail store is populated. That
is a different failure from an `IOSurface`/GPU black.

### 4.6 Wallpaper / picker

- `PosterBoard[42538]`, repeated 5x:
  `Data store migration not needed (current 24B156 vs stashed 24B156)` →
  `Beginning migration to Version 59` → **`Failed to migrate to Version 61 from 59`** →
  `Successfuly setup data store @ baseURL` →
  `Not cleaning up after successful data store migration` →
  `wallpaperPublisherDidReceiveObserverConnection: could not initialize data store: Error
  Domain=com.apple.PosterBoard.generalErrorDomain Code=0 "Data store could not be created for
  an unknown reason which…"`.
- `PosterBoard`'s last exit was by signal 9 (`launchctl list` → `-9`).
- `MercuryPosterExtension[4051]`: only `<PRRenderer …> Memory reclamation: Posting/Posted
  kCARenderMetalLayerMarkPurgeable notification`, `Calling CABackingStoreCollect`,
  `CABackingStoreCollect completed`, and scene/observation bookkeeping.
- `PhotosPicker` never appears in the log; the picker runs inside `Photos`/`PhotosUI` and
  `Photos` holds no GPU user client.

### 4.7 Other live signals

| Signal | Value |
| --- | --- |
| Physical memory | 3,942,432,768 B (4 GB, A12 device) |
| `vm_stat` | free 3,137 pages, purgeable 1,659, compressed 105,393 pages, compressor 35,476 pages, 41,298 pages purged, swapins/swapouts 0 |
| `kern.memorystatus_vm_pressure_level` | 1 |
| `jetsam` reaper stats | 554 kills, 2,473 MB freed total |
| `iogpu` sysctls present | `iogpu.wired_lwm_mb`, `iogpu.dynamic_lwm`, `iogpu.wired_limit_mb`, `iogpu.debug_flags`, `iogpu.disable_wired_collector`, `debug.iogpu.*`, `debug.iosurface.iofence_ddd` |

Note: memory is tight (free pages in the low thousands with ~1.4 GB in the compressor), which
makes `assetsd`/photo pipelines purgeable-heavy, but no purgeable-GPU error was logged.

---

## 5. Root-cause determination, one hypothesis at a time

| Hypothesis | Verdict | Evidence |
| --- | --- | --- |
| `BackgroundExecutionNotPermitted` aborts cause (a) or (b) | **Not supported** | 0 occurrences in 20,684 live lines and in targeted captures; `runningboardd` role sets succeed. Round 9's only such link was speculative. `live-read-only` |
| Missing `applegpu_g11p` pipeline slices cause (a)/(b) | **Partly supported, only for backboardd** | 8 `Unable to find function … in binary archives` for 4 pipelines, all `backboardd`. No evidence that Photos or the picker hit it. `live-read-only` |
| `IOSurfaceAllowsPixelSizeCasting` causes the black | **Mechanism confirmed for the old Photos crash only** | `IOGPU.framework` `24B156` `.cold.4` is reached when descriptor bytes-per-row ≠ `IOSurfaceGetBytesPerRow()` and the predicate is false. The predicate is `[IOSurfaceClient+0x2c]` bit 0, stored from `[client+0x3b8]` bit 16, set from the `IOSurfacePixelSizeCastingAllowed` property in `parse_properties()`. No such abort was logged this boot, and the local thumbnails render from `.ithmb`. `static` + `exact-firmware` + `live-read-only` |
| `IOGPUFamily 104.6.4 → 162.16.1` paging/purgeable methods cause (a)/(b) | **Excluded for this device/boot** | `IOGPUFamily` is not loaded (0 registry nodes), and the booted kernel is `104.6.4`, which has none of `IOGPUVirtualMemory`, `copyMappings`, `updateMappings`, `set_resource_purgeable`. `live-read-only` + `exact-firmware` |
| `IOGPU.framework` mapping path is unusable on `22H390` | **Static concern, not observed active** | `24B156` `IOGPU.framework`'s `updateBufferMappings:heap:operations:count:` builds kernel commands through `IOGPUMetalCommandBufferStorageBeginKernelCommands`; the `22H390` command executor only understands its own 8-command set. But no `updateBufferMappings`/`copyBufferMappings` error appears live, and `AGXMetalA12` (the driver that would invoke it) is built for this platform. `static` + `unverified-hardware` |
| PosterBoard data store causes the black picker | **Best supported** | `Failed to migrate to Version 61 from 59` and `could not initialize data store` repeated on every launch. `live-read-only` |
| Cloud Photo Library download failures cause the black grid | **Best supported for (a)** | 382 failed resource requests (mostly cancelled, 35 `System conditions no longer appropriate`). `live-read-only` |

---

## 6. `IOSurfaceAllowsPixelSizeCasting`: the semantic store site

This answers the Round 9 open item.

**Getter** (`IOSurfaceClient::allowsPixelSizeCasting`-equivalent), `22H390`/booted
`IOSurface` at `0xfffffff009ce7c10`:

```text
ldr  x8, [x0, #0x10]      ; IOSurfaceClient
ldrb w0, [x8, #0x2c]      ; bitfield byte
ret
```

`24B156` folds the same read into `and w0, w8, #0x1` at `0xfffffff009c00f34`.

**Store site** (`parse_properties`-style function, booted `IOSurface`, `22H390` identical
shape):

```text
0xfffffff009cd7d40  adrp x1, <cstring>; add x1, x1, "IOSurfacePixelSizeCastingAllowed"
0xfffffff009cd7d48  sub  x2, fp, #0x70         ; bool out
0xfffffff009cd7d4c  mov  x0, x20              ; property dict
0xfffffff009cd7d50  bl   <getBoolProperty>
0xfffffff009cd7d54  ldr  w8, [x19, #0x3b8]    ; client flags
0xfffffff009cd7d58  cbz  w0, +0x10
0xfffffff009cd7d5c  ldurb w9, [fp, #-0x70]
0xfffffff009cd7d60  bfi  w8, w9, #16, #1      ; flags.bit16 = property
0xfffffff009cd7d64  str  w8, [x19, #0x3b8]
0xfffffff009cd7d68  ubfx w8, w8, #16, #1
0xfffffff009cd7d6c  ldr  x16, [x25]           ; client pointer (PAC'd)
0xfffffff009cd7d90  strb w8, [x16, #0x2c]     ; <-- the byte the getter reads
```

So the chain is: property `IOSurfacePixelSizeCastingAllowed` →
`clientFlags[+0x3b8]` bit 16 → `IOSurfaceClient+0x2c` bit 0 → `IOGPU`'s guard. The same
function parses `IOSurfaceBitsPerBlock` (`[+0x80]`) and `IOSurfaceSubsampling`
(`[+0x2c]` region at `0xfffffff009cd6818`), which is what feeds the geometry comparison.

**Line in `IOGPU.framework` that consumes it** (`24B156`, `0x20d73d0a4`):

```text
bl   _IOSurfaceClientIsInUse
cbnz w0, +0x14                 ; in-use surfaces skip the check
bl   _IOSurfaceAllowsPixelSizeCasting
ldr  x8, [sp, #0x78]           ; descriptor bytes-per-row
cmp  x8, x0
b.ne .cold.4                  ; "Pixel format bytes per pixel doesn't match IOSurface
                              ;  bytes per pixel (size casting disallowed by this IOSurface)"
```

Why the bit is false for a photo `CVPixelBuffer` is **not** established: it depends on what
`CMPhoto`/VideoToolbox put in the surface dictionary (no `IOSurfacePixelSizeCastingAllowed`
key, or `false`), which cannot be observed from an unentitled shell. `unverified-hardware`.

---

## 7. Shader-archive slices: what is and is not missing

- The archive lookup failures are `render pipeline` functions, and the failing pipelines
  are all `backboardd`'s (10 total failures across captures, 4 distinct pipelines in the
  latest window).
- `AGXCompilerCoreG9G12.framework/ds` contains the G9-G12 architecture descriptors
  (`g9`, `g10`, `g11`, `g12`, `g13`, …), while `AGXCompilerCore.framework/ds` contains only
  `g13`, `g14`, `g14x`, `g15g`, `g15p`, `g16p`, `hal*` plus blit/tensor/mapping descriptors.
  So the `24B156` split moved the G11/G12 descriptors into `G9G12`, which matches the donor
  redirect that `hybrid_macho_fix._apply_agx_hybrid27_abi_patches` performs on
  `AGXMetalA12` (`AGXCompilerCore.framework` → `AGXCompilerCoreG9G12.framework`,
  `agxa_compiler_hash` likewise): measured on device, the patched binary contains
  `AGXCompilerCoreG9G12` (1) while the `.liter8-hybrid27-orig` contains 0.
- What is missing is the **binary-archive entry** for those four functions, not the
  compiler plugin or the architecture descriptor: the compile succeeds
  (`Compilation SUCCESS`) before the lookup fails. Whether the archive should come from
  `AGXMetalA12.bundle`'s `ds.g11p`/`metallib`/`rtlib` set or from `MTLCompilerService`'s
  own archive is **not determined**; the device's `Metal.framework` ships only
  `MTLBVHBuilder/MTLECBE/MTLMeshShaderEmulator/default.metallib` and the AGX bundle ships
  `ei_rt/metal_rt/metal_rt_precise/raytracing_rt/vft_rt.metallib`.

---

## 8. `IOGPU.framework` capability/fallback probes

`24B156` `IOGPU.framework` (DSC, base `0x20d735000`) has no version or capability switch
string for the new mapping path; the only related strings are the selectors themselves
(`copyBufferMappingsFromBuffer:toBuffer:operations:count:`,
`updateBufferMappings:heap:operations:count:`), the mapping-thread machinery
(`_mappingQueue`, `launchMappingThread`, `allocateMappingCommandBuffer`,
`commitMappingCommandBuffer`, `_tier1ResourceMapping`, `_postMappingValue`), and the
purgeable object-level API (`setPurgeableState:` on resource/heap/tensor/ICB, with
`setPurgeableState not supported for resource`). There is a `DISABLE_GPUIO` string, but no
code path named for an old/new `IOGPUFamily` selection. So the framework has **no
capability probe to fall back on**: if a `24B156` client uses the mapping commands, the
kernel must implement them.

---

## 9. Proper long-term fix design

### 9.1 Photos black thumbnails (a)

1. **First, separate the two failure modes in tests.** A fixture test that drives
   `CMPhoto` decode → `VTPixelTransferSession` → `CVMetalTextureCache` on a surface without
   `IOSurfacePixelSizeCastingAllowed` must reproduce the `.cold.4` assert (it exists today as
   `Photos-2026-12-19-173923.ips`), and a CPL-mock test must reproduce the download-failure
   black grid. They are different bugs with different owners.
2. **For the pixel-size-casting assert**, add a resolver in `Sources/Liter8Core/Resolvers/`
   that patches the *policy input*, not the bit: locate `parse_properties` by the exact
   `IOSurfacePixelSizeCastingAllowed` ADRP+ADD (now a repeatable anchor, §6), then patch
   `IOGPU.framework`'s guard `b.ne .cold.4` → a checked branch only when the surface is a
   photo-backed `CVPixelBuffer` plane and the descriptor's bytes-per-row is a multiple of
   the surface's, so size casting is arithmetically safe. Never blanket-force the bit: the
   same bit gates every `IOSurface` client.
3. **For the black grid**, no kernel patch applies: it is `CloudPhotoLibraryErrorDomain 81`
   / `CKErrorDomain 4`. Either fix the network/account path or make Photos use local
   thumbnails (already present) by not requesting `JPEGMedium` for assets that have local
   thumbnails. That is a Photos-side policy, out of kernel scope.

### 9.2 Wallpaper picker black (b)

1. **PosterBoard data store.** The failure is a migration chain (`59 → 61`) that reports
   `Failed` while the process continues. A migration-verification step in
   `device/` provisioning (exact-build guard on `24B156`, check the store's schema version
   after migration, refuse to continue when `could not initialize data store`) is the
   smallest correct change; it does not patch anything, it makes the failure explicit and
   recoverable.
2. **Mercury renderer** is already doing purgeable reclamation correctly
   (`kCARenderMetalLayerMarkPurgeable` → `CABackingStoreCollect completed`). No evidence
   supports changing it.

### 9.3 Shader archive slices (backboardd)

1. Add an `AGXMetal` archive-resolution resolver/test pair: assert that for
   `gpu_gen=11` the archive lookup set includes the `AGXCompilerCoreG9G12` descriptors and
   the donor's `*.metallib` set. Since the compile succeeds and only the archive lookup
   fails, the fix is to make the archive key resolvable (correct `air-nt`/`metal framework`
   hash pairing) rather than to add pipeline names.
2. If the archive is genuinely absent from `24B156` for G11, the honest outcome is a
   documented unsupported feature for that pipeline family, not a forced success.

### 9.4 `IOGPUFamily` mapping path

- **Not a blocker for this device**, because `IOGPUFamily` is not loaded. If a future
  profile loads it, the `24B156` mapping commands (`kIOGPUKernelCommandCopyMappings`,
  `UpdateMappings`, `PostMappingWaitEvent`) are a kernel capability gap that no ABI shim
  can close faithfully (Round 9 §6.1). The correct gate is a profile-level requirement:
  refuse to boot a `24B156` `IOGPU.framework` against a kernel whose `IOGPUFamily` lacks
  `IOGPUResource::copyMappings`, unless the framework is built without the mapping path.

### 9.5 Tests

- `Tests/Liter8CoreTests`: anchor uniqueness for the `parse_properties` key reference
  (exactly 3 refs in booted `IOSurface`, exactly 3 in `24B156`), negative case with a
  modified key string, negative case with a duplicated `parse_properties` copy.
- Python integration: a fixture that feeds a synthetic surface dictionary without the key
  through the guard and expects the checked fallback instead of an abort.
- Device (explicit operator direction required): after a fix, open Photos, lock, unlock,
  and check for absence of `MTLReportFailure` and for thumbnail `.ithmb` hits.

---

## 10. What could not be verified

| Gap | Why | Smallest discriminating test |
| --- | --- | --- |
| Whether the black thumbnails the user sees are the CPL failures or something visual only | No UI interaction in this session; no `.ips` on the device | Open Photos after lock/unlock and capture 30 s of `-p Photos -p assetsd -p backboardd` while scrolling |
| Whether the four failing pipelines are what makes the picker black | The picker never logged; PosterBoard's data store fails independently | Open Wallpaper → Photos with Photos healthy in foreground; if the picker is black while Photos is not, it's PosterBoard |
| Which property value makes `IOSurfaceAllowsPixelSizeCasting` false for photo surfaces | Requires a surface dump from an entitled process | Host-side lldb breakpoint on the getter with a `CVPixelBuffer` surface, or a small host tool reading the surface dict |
| Whether the `24B156` mapping path is ever exercised by `AGXMetalA12` | `AGXMetalA12` is a don't-care-read file for `cat` from an absolute path (subpath quirk); analysis was done from `/tmp` copies by relative path | Check `AGXMetalA12` for `copyBufferMappingsFromBuffer:`/`updateBufferMappings:` selectors (none in the `__cstring` dump; selectors may live in `__objc_methname`) |
| Whether `IOGPUFamily` loading would change anything | It is simply absent on this device | Compare a boot with a profile that loads it, on hardware, with the same capture |

---

## 11. Ranked assessment

1. **Cloud Photo Library download failures** for the black thumbnails (382 failed requests,
   35 with `System conditions no longer appropriate`). Local thumbnails are intact.
2. **PosterBoard data-store migration failure** for the black wallpaper picker.
3. **Missing binary-archive render pipeline functions** for `backboardd` (real, logged,
   GPU-side, but no observed link to Photos or the picker).
4. **`IOSurfaceAllowsPixelSizeCasting` geometry guard** as the confirmed mechanism of the
   earlier Photos abort; root cause of the false bit still open.
5. **`IOGPUFamily` generation gap**: excluded on this device (kext not loaded, kernel
   `104.6.4`).

---

## 12. Limits

- No UI interaction, no lock/unlock, no reboot, no daemon restart was performed.
- No `.ips` reports are available on the device this boot; the only crash reports are the
  host copies in `/private/tmp/r9log`, `/private/tmp/r8_crashes`, `/private/tmp/l8hunt/ips`.
- Some `/System` reads behave oddly for absolute single-file paths (`cat
   /System/.../AGXMetalA12` → ENOENT while `ls` and relative `cat` work); this is a device
  subpath quirk, not a modified file, and was worked around by `cd` + relative path.
- `ipsw kernel extract` output for the booted `IOSurface` is byte-identical in structure to
  the Round 9 `22H390` copy (same UUID `6C6A5020-…`, same `372.5.2.0.0`), which is the
  expected consequence of the booted kernel being `22H390`-based.

## 13. Status

**ISSUES** (not `PASS`): the two symptoms are now attributed to non-GPU causes
(Photo Library cloud downloads, PosterBoard data store) plus a real but unrelated
shader-archive gap, and the two GPU hypotheses named in the task
(`BackgroundExecutionNotPermitted`, `IOGPUFamily` paging/purgeable) are not supported by
this boot's evidence. `IOSurfaceAllowsPixelSizeCasting`'s store site is located; the
reason the bit is false for photo surfaces remains unverified.
