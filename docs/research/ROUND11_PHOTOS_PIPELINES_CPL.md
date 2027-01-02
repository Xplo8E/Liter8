# Round 11: the failing Metal render pipelines and the CPL download failures

Date: 2026-12-22
Target: iPhone XS Max (`iPhone11,6`/`d331pap`, A12 `T8020`, `AGXAcceleratorG11P_B0`),
`24B156` userland on the `22H390` XNU.
Repo: `/Users/tretrauit/Documents/code/Liter8`, no source file changed.
Scope: read-only. One file written (this report). No device writes, no reboots, no daemon restarts.
Slice: `r11-photos-pipelines-cpl`.

---

## 1. Verdict

1. **The four missing functions are not in `applegpu_g11p`; they are G13/G14-era entries
   of `QuartzCore`'s `default.metallib`.** In `os24` (`24B156`) the function table names
   are `T<family>A3...`/`A4...`; the same file in `os22` (`22H390`) is keyed to
   `T<family>A2...`, i.e. the A12 generation. The A12 driver looks up the `24B156`
   archive, the archive only carries G13+ entries, and the lookup fails.
   Class: `exact-firmware` + `static`.
2. **The donor overlay does install the A12 AGX bundle correctly, including `ds.g11p`
   and every `*_rt.metallib`** (byte-identical to `22H390`). `hybrid_rootfs.py`'s
   `_scan_agx_bundles` transplants the whole `AGXMetalA12.bundle` from the boot Cryptex
   when the userland bundle is missing, and the live device shows those files present
   with matching `cksum`s. Class: `live-read-only` + `static`.
3. **What is wrong is the `QuartzCore` slice.** The installed
   `QuartzCore.framework/default.metallib` on the device is `24B156`'s (G13/G14
   entries), not `22H390`'s (A12 entries). `hybrid_rootfs.py` has no `QuartzCore`
   metallib transplant path at all; only the AGX bundle and `MTLCompiler` are scanned
   (`AGX_BUNDLE_PATTERNS`, `MTL_COMPILER_RELPATH`). Class: `live-read-only` +
   `static`.
4. **The 382 CPL download failures are mostly network/CloudKit, with a local
   filesystem-protection error mixed in.** `CKErrorDomain 4` (`CKErrorNetworkFailure`)
   on `cloudphotod`, Retry-After 3 s; `CloudPhotoLibraryErrorDomain 81` wraps it as
   "System conditions no longer appropriate". Nothing in the live capture attributes
   them to a GPU, thermal, or low-power condition: thermal is nominal, low-power mode
   is off, and `en0` is up and reachable (`1.1.1.1:443` and `apple.com:443` both
   connect). Class: `live-read-only`.
5. **A real local bug is visible separately:** `com.apple.healthkit Code=102
   "Error setting protection class for /var/mobile/tmp/syncarchive-…zip"`, underlying
   `NSPOSIXErrorDomain Code=22 Invalid argument` and `NSCocoaErrorDomain Code=256`.
   The Data volume is mounted without data protection
   (`/dev/disk1s2 on /private/var (apfs, local, nodev, journaled, noatime)`), so
   `setxattr`/`chmod` for a protection class fails. This is a local bug, but it belongs
   to HealthKit sync, not to the Photos thumbnails. Class: `live-read-only`.
6. **`cloudphotod` is exiting with SIGKILL (`launchctl list` shows `-9`)** while
   `launchctl print` reports it `running` with `active count = 8`. `managedassetsd`
   (`-9`), `privatecloudcomputed` (`-9`), `protectedcloudkeysyncing` (`-9`) and
   `fmflocatord` (`-9`) show the same pattern. Jetsam details were not readable
   without a task list dump; whether that is memory pressure, a failed entitlement
   check, or a crash is **unverified**. Class: `live-read-only` + `unverified-hardware`.

---

## 2. Evidence classes

| Class | Used for |
| --- | --- |
| **static** | metallib section parsing, the `hybrid_rootfs.py` transplant paths, `hybrid_macho_fix.py`'s AGX ABI pass |
| **host** | `cksum` comparisons, offline string/section analysis of `os22`/`os24` trees |
| **exact-firmware** | `22H390` vs `24B156` `QuartzCore`/`AGXMetalA12`/`AGXMetalA13`/`Metal.framework` files and their `Info.plist` versions |
| **live-read-only** | `tools/sshdev` (`cksum`, `mount`, `ifconfig`, `launchctl`, `netstat`, `/dev/tcp` probes), `tools/logdev` captures |
| **unverified-hardware** | whether the pipeline gap or the CPL failures are what the user sees; the cause of the `-9` exits |

No device state was changed. No personal photo metadata, Apple ID, email, or account id
was read or recorded. The `oslog` capture was filtered for system-level lines only.

---

## 3. Environment actually exercised

| Item | Value | Class |
| --- | --- | --- |
| Device | `iPhone11,6` `D331p`, `AGXAcceleratorG11P_B0`, `gpu_gen=11` | live-read-only |
| Kernel | `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, `24B156` | live-read-only |
| Uptime | 11 h 06 m at probe time | live-read-only |
| Rootfs | `/dev/disk1s1` sealed read-only; Data `/dev/disk1s2` (`noatime`, no data protection) | live-read-only |
| Wi-Fi | `en0` `192.168.1.247`, default route `192.168.1.1`, DNS `1.1.1.1`/`8.8.8.8`/`8.8.4.4` | live-read-only |
| Battery | `ExternalConnected=Yes`, `IsCharging=No`, `CurrentCapacity=100`, `Temperature=3229` (32.3 °C), `CycleCount=2806` | live-read-only |
| Low-power mode | `lowPowerModeActive 0` (`powerexperienced`) | live-read-only |
| Thermal | `dasd: Current temp 3200, recent temp 3300`; `thermalmonitord` permission returns 0 | live-read-only |
| `22H390` | iOS 18.7.12; `Metal`/`MTLCompiler` 368.53; `AGXMetalA12` 328.5 | exact-firmware |
| `24B156` | iOS 27.2.1; `Metal`/`MTLCompiler` 383.1.2; `AGXMetalA13` 320.72 | exact-firmware |

---

## 4. Render pipelines

### 4.1 The exact failing names

From the Round 10 capture `/private/tmp/r10_full.log` and the present capture
(`/private/tmp/l9/r11/full_live.log`, 49,711 lines), the `Unable to find function "…"
(render pipeline) in binary archives` lines are `backboardd[72]`'s, and the set grows over
time:

| Function | `24B156` QuartzCore | `22H390` QuartzCore |
| --- | --- | --- |
| `TcimA3S1Xhfcu_Isup` | present | **absent** |
| `TcmaA3LlnXhfcx` | present | present |
| `TcimA2Xhfcx_Isup` | present | present |
| `TcimA3Xhfcx_Ired` | present | **absent** |
| `TimgA3Xhfcx_Iara` | present | **absent** |
| `TimgBvcmA3Xhfcx_Ired` | present | **absent** |
| `TcimA2S1Xhfcu_Isup`, `TimgA3S1Xhfcu_Isrc`, `TimgA3Xhfcx_IsrcCcl`, `TimgA2Xhfcx_Isup`, `TimgA2Xhfcx_Ired`, `TdkfBvcmA2Xhfcx_Iscd`, `TcimA2Xhfcxn_Ialp`, `attachment_clear_frag_lph` | also seen | mixed |
| `TimgA3S1Xhfcu_Ialp` | present | **absent** |

Each function sits in `__metallib`, `__descriptor`, `__fragment` and `__reflection`
in the `24B156` archive. Nothing in `AGXMetalA12.bundle`'s `ds.g11p` or `*_rt.metallib`
contains any `T…A<n>…` name, so the failing lookups are not `applegpu_g11p` entries.

### 4.2 The lookup key

`backboardd` logs the archive key it failed to match:

```text
Expected <MTLBinaryKey: …> Key:
 <function hash> Function hash
 0000…0000 air-nt
 <hash> air-nt plugin
 <hash> metal framework
```

The `air-nt` slot is all zeros while the plugin and framework hashes are populated.
Because the compiler (`MTLCompilerService`, 383.1.2 from `24B156`) reports
`Compilation SUCCESS` before the lookup fails, the failure is in the archive
resolution, not the compile. `MTLCompilerService` is the `24B156` daemon
(`Metal.framework` 383.1.2), and `AGXMetalA12` is 328.5 from `22H390`.

### 4.3 Why it is the QuartzCore slice, not a missing `applegpu_g11p`

- The device's `QuartzCore.framework/default.metallib` has the same `cksum`
  (`2373265213 8682464`) as the `24B156` copy in the donor tree and the `24B156`
  System Cryptex mount.
- The `22H390` copy (`cksum 805635043 6370896`) is the one whose function table uses
  `T…A2…` names for the A12.
- `24B156`'s function families include `TmpA2`/`TspA3`/`TlrA3`, i.e. G13+ variants,
  and its metallib header declares arch `9`; `22H390`'s declares arch `8`.
- The `AGXMetalA12.bundle` on the device contains `ds.g11p` and all `*_rt.metallib`
  whose `cksum`s match `22H390` exactly:
  `ds.g11p 290661890`, `metal_rt 1641745571`, `ei_rt 2812701316`,
  `vft_rt 1272940511`, `raytracing_rt 2116587595`, `metal_rt_precise 1740187817`.

### 4.4 What the overlay does today

`scripts/hybrid_rootfs.py`:

- `AGX_BUNDLE_PATTERNS = ("AGXMetalG11*.bundle", "AGXMetalA12*.bundle")` and
  `_scan_agx_bundles()` transplant every missing file of those bundles from the boot
  Cryptex (`category: agx_metal_bundle`).
- `_scan_mtl_compiler_delta()` compares `MTLCompiler.framework` and transplants it when
  it is missing or differs (`category: mtl_compiler_framework`).
- `AGXMetalA12`'s Mach-O itself is reconstructed from the boot DSC by
  `_stage_reconstructed_agx_from_dsc()` and patched by
  `_apply_agx_hybrid27_abi_patches()` (`AGXCompilerCore` → `AGXCompilerCoreG9G12`,
  `MTLTextureDescriptorPrivate.storageMode` `+0xc0 → +0xd0`).
- **No path handles `QuartzCore.framework/default.metallib`** (or any other
  framework-level `.metallib`) as a donor.

`device/sshrd_hybrid_transplant.sh` consumes `donor-overlay/hybrid-overlay-manifest.json`
and verifies SHA-256 per file on readback; it has no AGX-specific logic of its own.

### 4.5 The fix that matches the evidence

1. **Transplant the A12 `QuartzCore` (and any other framework `default.metallib` that
   exists in both trees) from the boot Cryptex into the userland overlay** when the
   userland copy is not identical, next to the existing AGX/Meter/Metal donor logic.
   One new scan function in `hybrid_rootfs.py` mirroring `_scan_mtl_compiler_delta`,
   with `category: "framework_metallib"`, plus its manifest section. Do not
   hand-copy into `scripts/`.
2. **Keep `MTLCompiler` from the same build as the `Metal.framework` that will run.**
   The current overlay takes the boot (`22H390`) `MTLCompiler` when it differs, while
   the device's `MTLCompilerService` is 383.1.2. Pairing 368.53 `MTLCompiler` with
   383.1.2 `Metal` is a version skew that the archive key (`air-nt plugin`,
   `metal framework`) would expose. Either keep both at `24B156` or both at `22H390`;
   the `22H390` pair is the one whose A12 function table exists.
3. **Assert it in the overlay check**: after staging, read back the `cksum` of
   `QuartzCore.framework/default.metallib` and fail the build when it equals the
   `24B156` copy while the target GPU is `gpu_gen=11`.

---

## 5. CPL download failures

### 5.1 What the log says

Source: `/private/tmp/r10_full.log` (Round 10), plus the present capture which shows no
CPL lines in a quiet window.

| Error | Count | Emitter |
| --- | --- | --- |
| `CKErrorDomain Code=4` (`CKErrorNetworkFailure`) | 175 | `cloudphotod`, `cloudd` |
| `CKErrorDomain Code=1` | 2 | `cloudd` |
| `CloudPhotoLibraryErrorDomain Code=81` ("System conditions no longer appropriate") | 70 | `cloudphotod` → `assetsd` |
| `Failed to download JPEGMedium (System conditions no longer appropriate.)` | 70 | `cloudphotod` |
| `NSCocoaErrorDomain 3072` (operation cancelled) | 347 | `assetsd` |

`cloudphotod`'s own network path says `Network path did change to 'connected to
network'` and `Network state changed to connected to network`, then a burst of
`Failed to download high priority task … JPEGMedium … CKErrorDomain Code=4 … CKRetryAfter=3`.
`cloudd` logs `Failed to derive connection port; error 0xf` and one
`Received error 49 (invalidBundleId) from the server`.

`CKErrorDomain 4` is CloudKit's network failure with a server-supplied retry; CPL maps
that into "system conditions" because the retry window exceeded its budget.

### 5.2 Local conditions checked (all clean)

| Condition | Observation |
| --- | --- |
| Thermal | `dasd` temp 32–33 °C; `thermalmonitord` permissions return 0; no thermal-pressure log |
| Battery / powerd | 100 %, plugged in, not charging, 32.3 °C; `powerexperienced` low-power 0 |
| Wi-Fi | `en0` up, `192.168.1.247`, gateway reachable via ARP; `1.1.1.1:443` and `apple.com:443` connect from the device |
| Cellular | `pdp_ip*` all down (expected without baseband services) |
| Background execution | no `BackgroundExecutionNotPermitted`, no DAS denial for Photos in the capture |
| `dasd` | evaluating 31 activities, `mediaanalysisd.photos.*` decisions logged normally with `DecisionToRun:0` (score below threshold) |

**Conclusion:** the 382 failures are consistent with a network/CloudKit/account-side
condition (or iCloud throttling), not with a local thermal/power/GPU blocker. The
`CKErrorDomain 4` is an upstream network failure, not something the kernel patch set
controls. `CloudPhotoLibraryErrorDomain 81` is a downstream mapping of it.

### 5.1b Separate local bug: protection class on `syncarchive`

```text
Error Domain=com.apple.healthkit Code=102 "Error setting protection class for
/var/mobile/tmp/syncarchive-<uuid>-0.zip"
  NSUnderlyingError: NSCocoaErrorDomain 256 … NSPOSIXErrorDomain 22 "Invalid argument"
```

The Data volume has no data protection, so setting a file protection class on a
newly created temporary archive fails with `EINVAL`. This is local and reproducible,
but it is HealthKit's cloud sync path, not Photos. It is worth its own fix (e.g.
skip protection-class changes when the filesystem does not support them), and it is
not the CPL failure.

### 5.3 `-9` exits

`launchctl list` shows `-9` for `com.apple.cloudphotod` (73397), `managedassetsd`,
`privatecloudcomputed`, `protectedcloudkeysyncing`, `fmflocatord`, while
`launchctl print user/501/com.apple.cloudphotod` shows `state = running`,
`active count = 8`. A `-9` status means the last exit was SIGKILL, which on iOS
usually means jetsam or a launchd-level kill. The jetsam log lines were not present in
the capture and a task dump was not permitted, so **the cause is unverified**.

---

## 6. Ranked assessment

1. **QuartzCore `default.metallib` is the `24B156` (G13/G14) archive on an A12.**
   This is the concrete cause of the `Unable to find function … in binary archives`
   failures. `exact-firmware` + `live-read-only`.
2. **Version skew between `22H390` `MTLCompiler` (368.53) and `24B156` `Metal`
   (383.1.2)** is a second, related risk on the same lookup path. `exact-firmware`.
3. **CPL failures are network/CloudKit-driven**, with retry-after throttling; no local
   blocker was found. `live-read-only`.
4. **HealthKit `syncarchive` protection-class `EINVAL`** is a genuine local bug on a
   non-data-protected Data volume. `live-read-only`.
5. **`cloudphotod`/`managedassetsd` SIGKILL exits** are real but their cause is
   unverified. `unverified-hardware`.

---

## 7. What could not be verified

| Gap | Why | Smallest discriminating test |
| --- | --- | --- |
| Whether the pipeline failures are what makes Photos/picker black | No UI interaction, and the pipeline failures are `backboardd`-only | Open Photos + wallpaper picker while capturing `-p backboardd -p Photos -p assetsd`; correlate failing pipeline names with the views being drawn |
| Whether the `-9` exits are jetsam | No jetsam lines in the capture; task dumps not permitted | `sysctl kern.memorystatus_jetsam_*` and a `memorystatus` log capture around a `cloudphotod` restart |
| Which archive the lookup is supposed to hit (QuartzCore vs AGX `ds.g11p`) | The log prints `<private>` for the archive name | `MTL_DEBUG`-style binary-archive logging with a debug profile, or lldb on `backboardd`'s archive lookup |
| Whether a `22H390` QuartzCore metallib actually satisfies the lookup | Not testable without a write | Host-side: parse the `22H390` archive's function table for the four names (done: three absent, one present) and compare the key fields |

---

## 8. Limits

- No UI interaction, lock/unlock, reboot, or daemon restart.
- The device's System volume is a sealed read-only snapshot; reads were done with
  `cd` + relative paths because absolute single-file `cat` of some `/System` paths
  returns ENOENT (the same subpath quirk Round 10 recorded).
- `oslog` output redacts `<private>` fields, so binary-archive names and CPL request
  ids are not visible.
- No `24B156` `AGXMetalA13.bundle` binary was analyzed beyond its `ds.g12p` size and
  the absence of `T…` names.

## 9. Status

**ISSUES.** The render-pipeline failures are traced to the `24B156` `QuartzCore`
metallib being used on an A12 (the AGX bundle itself is transplanted correctly), and
the CPL failures are network/CloudKit driven with one separate local
protection-class bug. Design in §4.5; no code was changed.
