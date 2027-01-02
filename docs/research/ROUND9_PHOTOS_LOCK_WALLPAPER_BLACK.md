# Round 9: Photos black after lock/unlock, all-black wallpaper photo picker

Date: 2026-12-21
Target: iPhone XS Max (`iPhone11,6`, A12 `T8020`), iOS 27 (`24B156`) userland on `18.7.12`
(`22H390`) XNU, RootHide jbroot layout, read-only SSH.
Repo state: `main` at `289f2d7`, which contains `4784284` (GPU-role widening).
Scope: read-only. No device writes, no restarts, no reboots, no code changes. One
report file written.

---

## 1. Verdict

1. **The currently booted kernel does include the Round 8 GPU-role widening
   (`4784284`). CONFIRMED.** Extracting the kernel from the running boot set and
   comparing it byte-for-byte against the pristine `22H390` kernelcache shows all
   `2108` records of the booted plan applied, including
   `kernel.hybrid-gpu-role.accept-compare` (`1f070071` -> `1f1f0071`) and
   `kernel.hybrid-gpu-role.accept-branch` (`c1260054` -> `c8260054`). The
   reconstructed image hashes identically to the booted one
   (`sha256 3a09f270…8a5b2d7e`).
2. **The `Photos` crash that exists is not a GPU-role abort.** `Photos-2026-12-19-173923`
   is `SIGABRT` from `MTLReportFailure` inside
   `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:].cold.4`,
   i.e. an assertion while wrapping a `CVPixelBuffer` `IOSurface` as a Metal texture.
   It is an `IOSurface`/texture-argument failure, not
   `kIOAccelCommandBufferCallbackErrorBackgroundExecutionNotPermitted`.
3. **On the current boot, no GPU role-application failure is observable, and none of the
   processes named in the task got a GPU-managed role**: `runningboardd` logs only
   `Ignoring GPU update because this process is not GPU managed` and
   `Ignoring role changes because this process is not role managed`. So the role path is
   not even being exercised for `Photos`, `PhotosPicker`, `MercuryPosterExtension`,
   `PosterBoard`, `PhotosPosterProvider`, `WidgetRenderer_Default` or `Preferences`.
4. **The role widening is inside `setpriority`, and `IOGPUFamily` in neither kernel reads
   the process field it writes.** Static: the `22H390` patch writes bit 4 of
   `[proc+0x3f0]`; a scan of `com.apple.iokit.IOGPUFamily` in both kernelcaches finds no
   access at `+0x3f0`/`+0x3f1` at all. So `setpriority` role state cannot be what
   `IOGPUFamily`'s submission path consults, and the widening cannot by itself clear a
   `BackgroundExecutionNotPermitted` abort raised by `IOGPUFamily`.
5. **`IOGPUDeviceSetAppGPURole` is not an `IOGPUFamily` user-client method on `24B156`
   either**, and no `AppGPURole` string exists in either `IOGPUFamily`. The role the
   Round 8 note attributes to `IOGPU` selector `0x21` is not supported by the strings or
   method tables of the shipped kexts.

---

## 2. Evidence classes

| Class | What is in it here |
| --- | --- |
| **Static** | Kernel/kext disassembly and string tables of the local `22H390` and `24B156` kernelcaches; Liter8 resolver source |
| **Host** | Resolver runs, kernel extraction, byte comparison, patch-record replay |
| **Exact-firmware** | The `22H390` kernelcache of this device's IPSW; the `boot-hybrid-sep` plan record set |
| **Live read-only** | SSH reads: `sysctl`, `dmesg`, `ioreg`, `ps`, `launchctl list`, unified log store, `.ips` reports |
| **Unverified-hardware** | Which kernel path actually raises the abort; whether a role fix clears the black thumbnails |

---

## 3. Method and log-access notes

- Device: `tools/sshdev` only, read-only commands. `kern.boottime` =
  `Mon Dec 21 06:10:17 2026`, `kern.osversion` = `24B156`,
  `kern.version` = `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`.
- The boot kernel was extracted from the running boot set
  (`work-d331pap-hybrid27/Ramdisk/Kernelcache.im4p`, `sha256 b7b0427b…f5d523`,
  written at `06:06`, ten minutes before the boot) with `ipsw img4 im4p extract`.
- The unified log store was copied over SSH and read on the host with
  `log show -A <store>.logarchive`. **A plain `-D` directory fails on this host
  ("corrupt or incomplete")**, and message text only renders in archive mode. Most
  message text still needs the per-process `uuidtext` entries, which this store mostly
  lacks, so many lines show as `<compose failure [shared UUID]>`; process identities
  come from `processID ==` predicates, which do resolve.
- `dmesg` on this device prints a rotating kernel buffer tail dominated by WiFi/audio
  chatter; it contains no GPU, `setpriority`, Liter8 or patch-apply lines.

---

## 4. Is the widening in the booted kernel? (CONFIRMED, yes)

### 4.1 Host: the booted image is exactly the record set applied

| Item | Value |
| --- | --- |
| Pristine `22H390` kernelcache | `kernelcache.release.iPhone11,2_4_6` (58,114,048 B) |
| Booted kernel (extracted) | 58,114,048 B, `sha256 3a09f270…8a5b2d7e` |
| Records in `patch-records/boot-kernel.json` | `2108`, `2108` unique offsets |
| Differing bytes pristine -> booted | `6908`, all covered by record originals, none unexplained |
| Replaying the records onto pristine | byte-identical to the booted image |
| GPU-role words at `20125516`/`20125520` | `1f070071`/`c1260054` -> `1f1f0071`/`c8260054` |

### 4.2 Host: the resolver at `289f2d7` still emits them

`liter8 resolve kernel hybrid-gpu-role <22H390 kernelcache> --json` exits 0 with the two
records at `20125516`/`20125520`.
`liter8 resolve kernel boot-hybrid-sep <22H390 kernelcache> --json` exits 0 with
`2108` records and `2108` unique offsets, including both `kernel.hybrid-gpu-role.*`
records. This matches the device boot plan, so the "2,108-record `boot-hybrid-sep` boot"
in the task is the same plan the device is running.

### 4.3 Live read-only: corroboration

- `Ramdisk/liter8-boot.json`: `kernelPlan = boot-hybrid-sep`, `mode = normal`,
  `profileID = iphone11,6-d331pap-22H390`, `withSep = true`.
- `runningboardd` (pid 35) holds `com.apple.private.set-gpu-role`,
  `com.apple.agx.gpurole`, `com.apple.private.kernel.setpriority-darwin-role`,
  `com.apple.private.jetsam.modify-priority` (read with `ldid -e`).

### 4.4 Caveat on the live log

The current-boot log store no longer holds the early boot segments (oldest retained
lines start after boot, and most process `uuidtext` is gone), so the count of
`Error setting Darwin GPU` lines for this boot **cannot be re-derived live**. Round 8's
tally (`1490` successes for `"Denys"`, `1717` `EINVAL` for `Backgrounds`/
`UserInteractives`/`UserInteractiveFocals`) predates the widened kernel and cannot be
reused as a current measurement.

---

## 5. Live read-only: what the current boot shows

| Observation | Result |
| --- | --- |
| `ioreg` `AGXAcceleratorG11P_B0` | matched `gpu,t8020`, `gpu_gen=11`, 23 `AGXDeviceUserClient` + 1 `IOGPUDeviceUserClient` + 1 `IOGPUMemoryInfoUserClient` |
| GPU user-client owners | 112 `backboardd`, 2 `runningboardd`, 2 `MercuryPosterExt`, 3 `PhotosReliveWidg` |
| `Photos`, `PhotosPicker`, `PosterBoard`, `PhotosPosterProvider`, `Preferences`, `WidgetRenderer_Default` | **0 GPU user clients** (`PosterBoard` not running: `launchctl list` shows `-` `-9`) |
| `runningboardd` GPU lines (last 5 min) | 6x `Ignoring GPU update because this process is not GPU managed`, 3x `Ignoring role changes because this process is not role managed`, 3x `Set darwin role to: NonUserInteractive` |
| `runningboardd` `Error setting Darwin GPU` | none found in the retained store |
| `runningboardd` kernel coalition-role call | `Kernel call to get coalition roles for PID … failed: ret -1, errno 2` (several) |
| Kernel identities present | `backboardd`, `runningboardd`, `SpringBoard`, `MercuryPosterExtension`, `chronod`, `photofaced`, `photosfaced`, `mediaanalysisd`, `MTLCompilerService` |

Reading: role management for these processes is currently short-circuited in
`runningboardd` ("not GPU managed" / "not role managed") before any role is applied.
Whether that is normal for a non-GPU-managed extension or is itself the regression
cannot be settled from this store, which is listed in §8.

---

## 6. Static: does the widening address the abort?

### 6.1 Where the widening acts

`22H390` `setpriority` (`0xfffffff008335550`, syscall 96) GPU case `which == 5`. The two
patched instructions decide whether the requested role reaches the shared tail that
calls `0xfffffff007ee2618`, whose only write is
`bfi w9, w8, #4, #1` on `[proc+0x3f0]` (Darwin-background bit). Widening `cmp #1`/`b.ne`
to `cmp #7`/`b.hi` accepts roles `0..7`.

### 6.2 Who reads that bit

Host scan of both kernelcaches for loads/stores of `w` at `+0x3f0` and bytes at
`+0x3f1`, attributed to each kext by its `LC_FILESET_ENTRY` VM range:

| Kext | `22H390` | `24B156` |
| --- | --- | --- |
| `com.apple.iokit.IOGPUFamily` | **0 hits** | **0 hits** |
| `com.apple.iokit.IOSurface` | 0 hits | 0 hits |
| `com.apple.AGXG11P` / `AGXG12P` | 1 tenuous hit, not a `proc` field | 0 hits |

There are many such accesses elsewhere in the kernel (163/26 `ldr w,[x,#0x3f0]` in the
main kernel text alone), so the field is read, but not by the GPU kexts.
**Consequence:** `IOGPUFamily`'s submission path does not consult the Darwin-background
bit that `setpriority` writes, so the widening cannot change `IOGPUFamily`'s decision to
abort a command buffer.

### 6.3 Which path actually gates submission (static, partial)

- `IOGPUDeviceUserClient` external methods in both kernels include
  `s_submit_command_buffers`, `s_submit_io_commands`, `s_new_command_queue`,
  `s_create_io_command_buffer`, `s_perform_io`. Neither kext has an `AppGPURole`,
  `SetAppGPURole` or `set-gpu-role` string.
- `24B156` `IOGPUFamily` does add `IOGPUDevice::set_resource_purgeable` /
  `IOGPUResource::setPurgeable(IOOptionBits, IOOptionBits)` plus a new
  `kIOGPUKernelCommandCopyMappings` path and many wire/unwire messages that `22H390`
  does not have (`%s: Failed to set purgeable state 0x%x`,
  `%s: Unsupported purgeability option (%u)`).
- The `Metal` string table in the `24B156` shared cache does carry the full error
  enumeration, including
  `kIOAccelCommandBufferCallbackErrorBackgroundExecutionNotPermitted` =
  "Insufficient Permission (to submit GPU work from background)" and
  `kIOAccelCommandBufferCallbackErrorProtectionViolation` = "Protection Violation".
  The abort text comes from the Metal/IOAccelerator side, not from `runningboardd`.

Conclusion at this level: the mechanism in the Round 8 notes (role -> deny bit ->
submission abort) remains **plausible but not established**, and the one link that the
widening assumes (that `IOGPUFamily` reads the widened state) is **not supported** by
the shipped kext code.

---

## 7. Static: the `Photos` crash is an `IOSurface`/texture-argument assertion

`Photos-2026-12-19-173923.ips` (pre-dating this boot), faulting queue
`com.apple.CMPhoto.jfifhw.workerQueue`, `EXC_CRASH`/`SIGABRT`:

```text
libsystem_c __assert_rtn
Metal MTLReportFailure / MTLReportFailure.cold.1
IOGPU -[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:].cold.4
AGXMetalA12 …
CoreVideo CVMTLTextureCreate
CoreVideo CVPixelBufferMetalTextureBacking::createTexture(CVImageBuffer*)
CoreVideo CVMetalTextureCache::createTextureBackingFromImageBacking(...)
```

This is a fail-fast assertion when creating a Metal texture from a photo `CVPixelBuffer`
`IOSurface`. It is consistent with the `IOSurface` ABI/argument work already in the hybrid
plan (678 `kernel.hybrid-iosurface-transaction` records, 85 `hybrid-iosurface`, 77
`hybrid-iosurface-shared`) and with the `kIOGPUCommandBufferCallbackErrorInvalidResource`
class of failure, **not** with the background-execution abort. The precise asserted
condition is not in the report, and the `.ips` has no `asi` field.

For contrast, the only other GPU-adjacent crash on this boot is unrelated:
`chronod-2026-12-21-061053` aborts in
`QuartzCore query_displays()` / `ensure_displays()` from
`+[CADisplay displays]` during `UIScreen` initialization, and `WidgetRenderer_Default`
breaks in `libswiftCore` `_debugPrint`, `EXC_BREAKPOINT`. Neither is a GPU-role abort.

---

## 8. What could not be verified, and the discriminating tests

| Gap | Why | Smallest discriminating test |
| --- | --- | --- |
| Whether `BackgroundExecutionNotPermitted` aborts still occur on the widened boot | Log store lost early segments and most `uuidtext`; `dmesg` has no GPU lines | Reproduce on device: open Photos, lock, unlock, then read the newest `Persist` segments for `kIOAccelCommandBufferCallbackErrorBackgroundExecutionNotPermitted` (or watch for `MTLReportFailure` "Insufficient Permission") |
| Whether `runningboardd` now successfully applies `Backgrounds`/`UserInteractives`/`UserInteractiveFocals` | Same log limitations | After the repro, count `Set Darwin GPU to "…"` success vs `Error setting Darwin GPU to "…"` lines |
| Which kernel path raises the abort (`setpriority` bit vs `IOGPUFamily` submission gate) | Requires runtime instrumentation; no `ktrace`/`dtrace` on device, `sudo` needs a password | `sudo dtrace -n 'fbt:com.apple.iokit.IOGPUFamily::entry {printf("%s", probefunc)}'` on the host-side device is not possible; instead a host-side test of `IOGPUDeviceUserClient` submission with a non-GPU-managed process |
| Whether the all-black wallpaper picker is the same cause as the lock/unlock black | Both are "black after a lifecycle transition" | Open Wallpaper -> Photos with Photos already healthy in the foreground: if the picker is black while Photos is not, the picker's extension host is the variable |
| `applegpu_g11p` missing archive slices in `QuartzCore`/Metal | Not re-measured: the current store has no `Unable to find function` lines, and the `24B156` `QuartzCore`/MTL pipeline state cannot be inspected without the full userland cache mount | While the picker is open, filter the log for `Unable to find function` / `applegpu_g11p slice` in `PhotosPicker` and `MercuryPosterExtension` |
| `MKBDeviceLockAssertion`, keybag, purgeable `IOSurface`, memory pressure on lock/unlock | No crash or log line attributable to them was found; `assetsd` and photo daemons show jetsam idle exits, not keybag failures | After lock/unlock, check `assetsd`/`photofaced` for `MKBDeviceLockAssertion` `EINVAL` and check `vm_stat`/`memorystatus` for pressure at the moment of blackening |

---

## 9. Ranked assessment

1. **`IOSurface`/texture-backing failure in photo pipelines** (best supported by a real
   crash: the `IOGPUMetalTexture` assertion). Explains black thumbnails after a
   transition that recreates textures, and the picker's all-black grid if every
   texture wrap fails.
2. **`IOGPUFamily` `24B156` purgeable-resource / mapping ABI gap** (static: `24B156`
   adds `set_resource_purgeable`, copy-mappings, wire/unwire messages that `22H390`
   lacks). A purgeable `IOSurface` that is purged on lock and cannot be re-mapped would
   produce exactly "black only after lock/unlock".
3. **GPU role / Darwin-background bit** (Round 8 C1). Still plausible as a cause of the
   abort code, but the widening is now booted and the `IOGPUFamily`-reads-the-bit link
   is not supported statically; treat as unproven, not as fixed.
4. **Missing A12 pipeline slices** (Round 8 C2). Not re-measured; would show as
   `Unable to find function` / `applegpu_g11p slice` in the affected processes.

---

## 10. Limits of this report

- No hardware or UI interaction was performed; the lock/unlock and wallpaper-picker
  symptoms were not reproduced in this session.
- The log store was read as far as its retained segments allow; early-boot segments and
  most process `uuidtext` were already rotated out.
- The `24B156` userland (`IOGPU.framework`, `Metal`, `QuartzCore`) was inspected only
  through the `dsc` string tables that the device log store provided, not through a
  full disassembly of the framework.
- `Photos`'s own internal thumbnail code was not inspected; no probe can run in its
  sandbox from an unentitled shell.
