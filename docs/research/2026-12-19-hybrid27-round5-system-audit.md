# Hybrid27 Round 5 — Proactive Full-System Audit & `VM_FLAGS_GUARD_OBJECT_OPTOUT` Fix

- **Date:** 2026-12-19
- **Track:** Track 8 (`deep-system-audit`)
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel
- **Active baseline:** 964-record `boot-hybrid-sep` (`kern.boottime`: `Sat Dec 19 15:00:50 2026`)
- **Status:** Confirmed P0 root cause fixed semantically in `KernelHybridVMFlagsResolver` (+5 in-place 4-byte edits, `964 -> 969` when wired; non-hybrid `boot-sep` remains `274`). Unit and real-firmware verification pending below; **boot kernelcache rebuild + reboot + hardware re-test required** (SSHRD rootfs deploy **not** required).

---

## 1. Executive Summary

Auditing a 15-second unfiltered `idevicesyslog` baseline (`161,906` lines: `2,075` `<Error>`, `586` `<Fault>`, `26,057` `<Notice>`, `18,730` `<Info>`, `92,338` `<Debug>`), live daemon state, `.ips` crash reports generated on the 964-record boot, a full 558-entry `sysent` diff, and `mach_trap_table` entries surfaced:

1. **Confirmed P0 (fixed in this track):** `22H390` rejects `VM_FLAGS_GUARD_OBJECT_OPTOUT` (`0x0040_0000`, bit 22) with `KERN_INVALID_ARGUMENT (4)` at all 5 `mach_vm_allocate` / `vm_allocate` / `mach_vm_map` / `vm_map` flag-validation sites. `24B156` `MetadataUtilities:_fd_mmap` unconditionally passes `0x0040_0001` (`VM_FLAGS_ANYWHERE | VM_FLAGS_GUARD_OBJECT_OPTOUT`) to `mach_vm_allocate`, breaking **every** Spotlight index on the device (`searchd` `105x/15s`), looping `assetsd` index drops (`103x + 74x = 177x/15s`), breaking `maild` searchable-item indexing (`CSIndexErrorDomain Code=-1000`), and driving `coreduetd.cpu_resource-2026-12-19-151340.ips` (90 s CPU / 132 s, 68%) `On Behalf Of: searchd [198]`.
2. **Confirmed open secondary findings (no fix landed in Track 8):**
   - `mach_port_construct()` / `libxpc` connection-port derivation returning `0xf` (`48` lines in 15 s across `MobileSafari`, `cloudd`, `bluetoothd`, `appleaccountd`, `StatusKitAgent`, `accessoryupdaterd`, `Runner`, `InputUI`, `mDNSResponder`, `StickerPickerService`, `wifid`). Kernel `mach_port_construct` flag layout diverged between `22H390` (`0xe00`/`0xf000`) and `24B156` (`0x1fc00`, adding bit 16 and `MPO_ENFORCE_REPLY_PORT_SEMANTICS = 0x2000`).
   - `MobileAsset` `com.apple.linguisticdata` short-term lock failure (`NoSharedLock 6582`, `errno: 2`, missing `/private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/com.apple.linguisticdata/`), hit by `kbd` and `Runner` (`286` `Runner` lines matching `linguisticdata` in 15 s).
   - `InputUI` errors (`UISceneSessionRoleSceneHosting` missing `"Secure Prediction UI Scene"` config, `PointerUI.pointeruid.default-service` incompatible port, 2 s result-accumulator timeout; last `launchctl` exit `-9`).
   - `mapssyncd` CoreData schema mismatch (`NSCocoaErrorDomain 134100` on `MapsSync_0.0.1_deviceLocalCache.db`, `49` `<Error>` lines / 15 s; downgrade/migration artifact).
   - Expected-by-design absence of `MNT_CPROTECT` on `/private/var` (`device/trustdfix/l8trustd.m:13-14`), causing SQLite file-protection strip warnings and `MobileSafari` `BiomeStorageError Code=5`.
3. **Cross-track findings (documented only; owned by Tracks 1–7):** `backboardd` IOSurface faults (`580x/15s`, Track 4), `bluetoothd` crash-loop (`81` `<Error>` / 15 s, Track 7 `#11`), `libusrtcp` ~3.4 ms `ETIMEDOUT (60)` (Tracks 5–6 `#10`), `audiomxd`/`CoreHaptics` (Track 2; see also Track 3 `#13` missing DT `/product/unique-model`), `dasd` `VirtualTemperature` (`35x/15s`), `mDNSResponder` `mStatus: -65537` (`36x/15s`, Track 5).

---

## 2. Live Device Evidence (964-Record Boot)

### 2.1 `.ips` Reports Generated Since `15:00:50`

Only 3 `.ips` reports were generated on the 964-record boot:

| File | Summary | Classification |
| --- | --- | --- |
| `ResetCounter-2026-12-19-150102.ips` | `Boot failure count: 2`, `Boot faults: btn_rst,btn_seq_reset wdog,reset_in1`, `Boot stage: 0x30`, `socId: 8020` | Prior hardware/reset event |
| `Discord-2026-12-19-150427.ips` | `EXC_BAD_ACCESS` / `SIGSEGV` in `-[CALayer actionForKey:] + 240`, `far=0x4800000001eeb6da` (`x8=0x4800000001eeb6d2`); thread 6 `com.discord.audio.session` at `-[AVAudioSession inputNumberOfChannels]` (`0x1a04416f0`); thread 4 `phoenix-start` in `libphoenix.dylib` (`far=0x10de7a000`) | Cross-track (Tracks 2 / 5; possible PAC/pointer corruption similar to prior-boot `AegirPoster`/`WeatherPoster`) |
| `coreduetd.cpu_resource-2026-12-19-151340.ips` | 90 s CPU over 132 s (68%), `On Behalf Of: 9 samples searchd [198]`, stack `CoreSpotlight -> SpotlightReceiver -> CoreDuet -> BiomeStreams -> BiomeStorage` | **Downstream symptom of Track 8 P0 (`VM_FLAGS_GUARD_OBJECT_OPTOUT`)** |

### 2.2 Top Error/Fault Signatures (`syslog_baseline.txt`, 15 s)

| Count | Process | Level | Signature | Owner |
| ---: | --- | --- | --- | --- |
| 580 | `backboardd` | Fault | `IOSurfaceQueryTransactionList got non-success return from kernel` | Track 4 |
| 346 | `cfprefsd` | Error | `Couldn't open <private> due to No such file or directory` | Benign missing-plist noise |
| 105 | `searchd` | Error | `Can't open dataclass:NSFileProtectionCompleteUntilFirstUserAuthentication - Not fully created` | **Track 8 P0 (fixed)** |
| 103 | `assetsd` | Error | `Drop search index failed ... PLSearchIndexingEngineLibraryServicesProvider` | **Track 8 P0 (fixed)** |
| 74 | `assetsd` | Error | `PLBackgroundJobHighPrioritySearchIndexingWorker worker reports error ...` | **Track 8 P0 (fixed)** |
| 69 ea | `Runner` | Error | 5x `UIKBDynamicRenderFactory` property setter warnings | App/UIKit warning |
| 36 | `mDNSResponder` | Error | `Sending mDNS message failed - mStatus: -65537` | Track 5 |
| 35 | `dasd` | Error | `VirtualTemperature unavailable across all AppleSmartBatteryPack nodes` | Power/battery sensor gap |
| 26 | `bluetoothd` | Error | `Failed to retrieve signing ID. ManagedConfigOverride state is false.` | Track 7 (`#11`) |
| 26 ea | `Runner` | Error | `MA-auto-set ... com.apple.linguisticdata` (`NoSharedLock 6582`, `errno: 2`) | Track 8 secondary (open) |
| 23 | `CommCenter` | Error | `SliceManager empty` | Cellular / baseband |
| 23 | `MobileSafari` | Error | `volume does not support data protection, stripping SQLITE_OPEN_FILEPROTECTION_* flags` | Expected (no `MNT_CPROTECT`) |
| 17 | `Runner` | Error | `Updating selectors after delegate addition failed ... NSCocoaErrorDomain Code=4099` | Secondary XPC/interruption |
| 13 ea | `Runner` | Error | `AVHapticClient` sync XPC errors | Track 2 |

### 2.3 Scoped Subsystem Audit

| Subsystem | Total / Err / Fault (15 s) | Live State | Verdict |
| --- | ---: | --- | --- |
| `searchd` (Spotlight) | 1,415 / 128 / 0 | Alive (pid 198); all 4 index dirs fail creation (`errorFile1/2/3`) | **Confirmed P0 fixed (`KernelHybridVMFlagsResolver`)** |
| `assetsd` (Photos index) | 6,758 / 177 / 0 | Loops dropping `searchIndexVersion: 18009 != 27016` -> `CSIndexErrorDomain -1000` | Downstream of P0 |
| `maild` | 309 / 2 / 0 | Alive (pid 468); `Envelope Index-wal` active; Spotlight index fails `-1000` | Downstream of P0 |
| `calaccessd` / `dataaccessd` / `contactsd` | 1 / 0 / 0, 1 / 0 / 0, 0 / 0 / 0 | Alive (161 / 940 / 163); `Calendar.sqlitedb-wal` & `AddressBook.sqlitedb-wal` active | Healthy in baseline window |
| `apsd` | 1,344 / 0 / 0 | Alive (pid 175); `aps.db-wal` active; `1,227x` debug `Returning connected NO on ultra constrained interface`; `_disconnectStream` reason 2 on `NonCellular`/`WWAN`; queries `com.apple.icloud.presence.mode.status` | No crash; transport-limited (see Track 5–6 `#10`) |
| `imagent` / `identityservicesd` / `callservicesd` | 2 / 1 / 0, 82 / 0 / 0, 84 / 0 / 0 | All alive (82 / 65 / 166); `sms.db-wal` active; `imagent` logs `### Interrupted` from `bluetoothd` restarts | Collateral from Track 7 `bluetoothd` |
| `chronod` | 6 / 1 / 0 | Alive (pid 134); 0 crashes; only error `XPC connection interrupted, resetting` | Collateral from Track 7 `bluetoothd` |
| `AegirPoster` / `WeatherPoster` / `PosterBoard` | 0 / 0 / 0 | No new `.ips` on 964-record boot (prior-boot `134444`/`134449` pointer corruption remains unresolved) | Unverified on this boot |
| `kbd` / `InputUI` | 749 / 23 / 0, 1,586 / 3 / 0 | `kbd` (599) hits `com.apple.linguisticdata` `errno: 2`; `InputUI` (395, last exit `-9`) logs scene-config, `pointeruid`, `2.0s` timeout, and `derive connection port 0xf` | Open secondary issues |
| `AuthenticationServicesAgent` / `passwordbreachd` | 2 / 0 / 0, 2 / 0 / 0 | Alive (426 / 907), 0 errors in 15 s capture | Healthy in baseline window |
| `MobileSafari` / `WebKit` | 6,034 / 62 / 0 | Loads; errors are `23x` SQLite data-protection strip, `8x`/`2x` `WebContent` file open `ENOENT`/`EPERM`, `5x`+`5x` missing `GenerativeModels` Biome streams, `3x` `IIOImageSource` missing `StartPage/defaultBackground`, `2x` `allocateImmovableConnectionPort (f)`, `2x` `BiomeStorageError Code=5`, `1x` `personaAttributesForPersonaType` `EPERM`, `1x` `SafariCore` passkeys `-25300` | Functional; noisy from missing `MNT_CPROTECT` & `0xf` |
| `atc` | 2 / 0 / 0 | Alive (pid 53), only benign `xpc_connection_cancel` | Healthy |
| `mapssyncd` | 140 / 49 / 0 | CoreData `NSCocoaErrorDomain (134100)` schema mismatch on `MapsSync_0.0.1_deviceLocalCache.db` | P2 persistent-store mismatch |
| `mobileassetd` | 932 / 26 / 0 | `nw_parameters_set_source_application_by_bundle_id_internal` delegation error for `com.apple.mobileassetd.client.com.apple.mobilesafari`, 4x channel-flow failures (likely `#10`), 2x `getStringValue` null type | Secondary |
| `triald` | 18,012 / 1 / 0 | `14,985` `<Debug>` lines polling runnable tasks / CFPrefs misses | Noise only |

---

## 3. Confirmed P0 Root Cause & Semantic Fix: `VM_FLAGS_GUARD_OBJECT_OPTOUT` (`0x0040_0000`)

### 3.1 Evidence Chain

1. **Spotlight index failure files (`errorFile1/2/3`)** in all four index directories (`NSFileProtectionCompleteUntilFirstUserAuthentication`, `NSFileProtectionComplete`, `Priority`, `MobileMailIndex`):
   - `ContentIndex.c:414: create index fail 2`
   - `JHContentIndex.c:1547: createIndex open indexIds fail, 2`
   - `ContentIndexCommon.c:299: indexState fd_create fail, 2`
   - `spotlight_heartbeat_last.plist`: `data_collection_error: 263168`, `version_build_previous: 22H390`, `version_spotlight: 2465.1.9` (previous `2333.57.1.101`).
2. **`fs_usage` (`searchd_mmap.txt` lines 49–62):** `open_dprotected` on `0.indexIds` succeeds (`F=16`), then 42 us later `guarded_close_np F=16` runs with **no `mmap` and no `ftruncate`**, followed by `unlink [2]` of all `0.index*` files:
   ```text
   15:40:53.505289  open_dprotected   F=16  (RWC_T_______)  0.indexIds
   15:40:53.505331  guarded_close_np  F=16
   15:40:53.505444  unlink            [2]   0.indexDirectory
   ```
3. **Userland caller (`24B156` DSC `MetadataUtilities:_fd_mmap`):** called from `SpotlightIndex:_open_index_file` (`0x1d61c5374`), passes `0x0040_0001` (`VM_FLAGS_ANYWHERE | VM_FLAGS_GUARD_OBJECT_OPTOUT`) to `mach_vm_allocate`:
   ```arm64
   0x1ba7abb68: ldr  w0, [x28]          ; mach_task_self_
   0x1ba7abb6c: add  x1, sp, #0x10      ; &addr
   0x1ba7abb70: mov  x2, x24            ; size
   0x1ba7abb74: mov  w3, #0x1           ; VM_FLAGS_ANYWHERE
   0x1ba7abb78: movk w3, #0x40, lsl #16 ; | VM_FLAGS_GUARD_OBJECT_OPTOUT (0x00400001)
   0x1ba7abb7c: bl   0x1c0116670        ; mach_vm_allocate
   ```
   Because `mach_vm_allocate` returns `kern_return_t` (`KERN_INVALID_ARGUMENT = 4`) without modifying `errno`, `errorFile2` reports the stale `errno = 2` left behind by earlier `unlink` calls.
4. **SDK & kernel comparison (`iPhoneOS27.0.sdk/usr/include/mach/vm_statistics.h`):**
   - `VM_FLAGS_USER_ALLOCATE = 0xFF40_709F` (`~ = 0x00BF_8F60`).
   - `VM_FLAGS_USER_MAP = 0xFFD0_709F` (`~ = 0x002F_8F60`).
   - Full-image scan for `MOVZ Wd, #0x8F60; MOVK Wd, #hi16, LSL #16`:
     - `24B156`: **9 hits** — 3x `0x00BF_8F60` (`0x32c4eb4`, `0x332bac0`, `0x332bb20`) and 6x `0x002F_8F60` (`0x31e4eb4`, `0x328e34c`, `0x332be48`, `0x332be9c`, `0x332cf24`, `0x332cfa0`). Bit 22 (`0x0040_0000`) is **allowed** everywhere; superpage bits `0x0007_0000` are rejected up front.
     - `22H390`: **5 hits** (all strictly inside `com.apple.kernel.__TEXT_EXEC,__text`, file range `0x00e4_4000..<0x0162_9bcc`, `va = fo + 0xfffffff007004000`):

| Function | `MOVK` File Offset | `MOVK` VA | Clean Word | Patched Word | Mask Transition |
| --- | --- | --- | --- | --- | --- |
| `mach_vm_allocate_kernel` | `0x00f4a528` | `0xfffffff007f4e528` | `0x72a01f08` | `0x72a01708` | `0x00f88f60 -> 0x00b88f60` |
| `mach_vm_allocate_external` | `0x00fa20d8` | `0xfffffff007fa60d8` | `0x72a01f08` | `0x72a01708` | `0x00f88f60 -> 0x00b88f60` |
| `vm_allocate_external` | `0x00fa213c` | `0xfffffff007fa613c` | `0x72a01f08` | `0x72a01708` | `0x00f88f60 -> 0x00b88f60` |
| `mach_vm_map_external` | `0x00fa26c4` | `0xfffffff007fa66c4` | `0x72a00d09` | `0x72a00509` | `0x00688f60 -> 0x00288f60` |
| `vm_map_external` | `0x00fa2728` | `0xfffffff007fa6728` | `0x72a00d09` | `0x72a00509` | `0x00688f60 -> 0x00288f60` |

5. **Downstream safety in `22H390`:**
   - `mach_vm_allocate_kernel` (`0x00f4a50c`) forwards flags in `x4` to `vm_map_enter` (`0x00f50c74`).
   - `vm_map_enter` keeps rejecting `0x0007_0000` (`VM_FLAGS_SUPERPAGE_MASK`) at `0x00f50cbc` (`tst x4, #0x70000`).
   - `vm_map_enter` does **not** read bit 22 (`0x0040_0000`) of `x21`: the hit at `0x00f515d0` (`lsr x0, x21, #0x16; and w0, w0, #0x40000000`) extracts **bit 52** (`22 + 30`), not bit 22.
   - `vm_map_enter_mem_object` (`0x00f54984`) and its checked tail do not read bit 22.
   - `22H390` uses first-fit allocation (no guard-object allocation policy), so accepting `VM_FLAGS_GUARD_OBJECT_OPTOUT` matches its documented semantics in `vm_statistics.h`.
   - Zero overlap with all 964 records in `work-d331pap-hybrid27/patch-records/boot-kernel.json`.
   - Note: `probe_sp` (arm64e live test binary calling `mach_vm_allocate` with `0x0040_0001` vs `0x0000_0001`) was compiled locally, **not** yet executed on the live device because Dropbear returned `Connection closed by remote host` (`SSH_EXIT=255`). Hardware confirmation of `kr=4 -> kr=0` remains pending after reboot.

### 3.2 Semantic Resolver Implementation

Added standalone (no hardcoded runtime offsets, zero caves, fails closed on missing/ambiguous/mixed/unsupported masks including `24B156`):
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridVMFlagsResolver.swift`
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridVMFlagsResolverTests.swift`

Discovery verifies:
1. All `MOVZ Wd, #0x8F60; MOVK Wd, #hi16, LSL #16; TST (X|W)n, (X|W)d; B.EQ` sites across `layout.executableFileRanges`.
2. Exactly 1 `mach_vm_allocate_kernel` (`TST X3, Xd`, preceded by `CBZ X0` and `PACIBSP`, fall-through `MOV W19, #4; B`).
3. Exactly 2 external allocate wrappers (`TST W3, Wd`, `B.EQ` target runs `EOR W3, W3, #1; MOV X4, #0` and tail-branches `B` directly to `mach_vm_allocate_kernel`).
4. Exactly 2 external map wrappers (`TST W4, Wd`, fall-through `MOV W0, #4; RET`, `B.EQ` target starts with `PACIBSP`, runs `EOR W4, W4, #1`, and calls `BL` one shared map helper).
5. All 5 sites share a single state (`clean` or `patched`). Each record clears only `0x0040` in `MOVK` (`imm16 & ~0x0040`).

### 3.3 Shared-File Wiring Snippets (Not Edited in Track 8 Workspace)

Per swarm convention to avoid merge conflicts across Tracks 1–8, shared wiring files were left untouched:

1. `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (inside `KernelBootHybridSEPResolver.resolve`, after line 198 `KernelHybridWorkloopFlagResolver().resolve(in: image)`; leaves `KernelBootWithSEPResolver` at `274` records):
   ```swift
            + KernelHybridWorkloopFlagResolver().resolve(in: image)
            + KernelHybridVMFlagsResolver().resolve(in: image)
   ```
   (`964 + 5 = 969` records standalone before integrating other tracks.)
2. `Sources/Liter8CLI/Support.swift` (after line 67 and line 325):
   ```swift
        "hybrid-vm-flags": KernelHybridVMFlagsResolver.name,
   ```
   ```swift
    case KernelHybridVMFlagsResolver.name:
        return try KernelHybridVMFlagsResolver().resolve(in: image)
   ```
3. `Sources/Liter8CLI/PatchCommands.swift` (line 32 help list): add `hybrid-vm-flags`.

---

## 4. Full `sysent` Diff (558 Syscalls, `22H390` vs `24B156`)

Comparing `22H390` `sysent` (`0xa28ff8`) against `24B156` `sysent` (`0xc350a8`), exactly 9 syscalls are `nosys` in `22H390` (`0x13663a4`) and implemented in `24B156` (`nosys=0x374e7d0`), all exported by `24B156` `libsystem_kernel.dylib`:

| Syscall | Name | `narg` / `arg_bytes` |
| ---: | --- | --- |
| 148 (`0x94`) | `_pipe2` | `2` / `8` |
| 149 (`0x95`) | `_dup3` | `3` / `12` |
| 164 (`0xa4`) | `_funmount` | `2` / `8` |
| 214 (`0xd6`) | `_fchflagsat` | `4` / `16` |
| 215 (`0xd7`) | `_getumask` | `0` / `0` |
| 246 (`0xf6`) | `_aio_readv` | `1` / `4` |
| 247 (`0xf7`) | `_aio_writev` | `1` / `4` |
| 249 (`0xf9`) | `_fsctlat` | `5` / `20` |
| 352 (`0x160`) | `_guarded_ftruncate_np` | `3` / `16` |

None of `SpotlightIndex`, `MetadataUtilities`, `SpotlightDaemon`, or `MobileAsset` import any of these 9 syscalls.

---

## 5. Open Secondary Findings

### 5.1 `mach_port_construct()` / `libxpc` Connection-Port Error `0xf`

- Observed `48` lines in 15 s (`syslog_baseline.txt`): `MobileSafari` (`16`), `cloudd` (`12`), `bluetoothd` (`4`), `appleaccountd` (`2`), `StatusKitAgent` (`2`), `accessoryupdaterd` (`2`), `Runner` (`2`), `InputUI` (`2`), `mDNSResponder` (`2`), `StickerPickerService` (`2`), `wifid` (`2`).
- `mach_trap_table[24]` (`_kernelrpc_mach_port_construct_trap`) copies `0x18` bytes (`sizeof(mach_port_options_t)`) in both `22H390` (`0xe7e140`) and `24B156` (`0x31e5710`).
- Inside `mach_port_construct`:
  - `22H390` (`0xe81f24`) masks `0xe00` and `0xf000`.
  - `24B156` (`0x31e99d0`) rejects bits above 16 (`lsr w9, w8, #0x11; cbnz w9, ...`), masks `0x1fc00` (port type mask `MPO_PORT_TYPE_MASK = 0x1dc00` minus `MPO_ENFORCE_REPLY_PORT_SEMANTICS = 0x2000`), and allows bit 16 (`0x10000`).
- `0xf` is `KERN_INVALID_NAME` (`15`), not `KERN_INVALID_ARGUMENT` (`4`); `libxpc` and `WebKit` fall back (`mach_port_allocate()`). Further tracing of the exact `0xf` return path in `22H390` `mach_port_construct` callees (`0xe79924`/`0xe79a10`) was deferred and needs a dedicated follow-up before changing IPC port semantics.

### 5.2 `MobileAsset` `com.apple.linguisticdata` (`NoSharedLock 6582`, `errno: 2`)

- `kbd` and `Runner` (`286` `Runner` lines mentioning `linguisticdata` in 15 s) call `-[MAAutoAssetSet _shortTermOpenSharedLockFile:...]` (`0x1aef1deb4`), which runs `open(path, O_RDONLY | O_SHLOCK | O_NONBLOCK)` on `/private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/com.apple.linguisticdata/shared_locks/atomic_instance_latest.locker`.
- The parent directory `com.apple.linguisticdata/` is missing while sibling UAF lock directories exist (`com.apple.odla`, `com.apple.parsec.sba`, `com.apple.siri.asr.hammer`, `com.apple.siri.uaf.platform`, `com.apple.siri.understanding`).
- No kernel mismatch proven; likely downstream of asset-download/delegation failures or unprovisioned lock state.

---

## 6. Verification

All commands ran in the Track 8 workspace (Swift tests via a scratch mirror symlinking the main repo's `vendor/{libimg4-spm,idevicerestore}`), reading direct exit codes with no `tail` pipes:

- `git diff --check`: `GIT_DIFF_CHECK_EXIT=0` (clean; no existing tracked files modified).
- `swift test --package-path "$MIRROR" --scratch-path "$SCRATCH/swift-build" -c release --filter KernelHybridVMFlagsResolverTests`: `TEST_EXIT=0`, **10/10 executed, 0 failed, 0 skipped** (7.028 s):
  - `testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel` — pass
  - `testFailsClosedOnMissingAnchors` — pass
  - `testFailsClosedOnMixedCleanAndPatchedState` — pass
  - `testFailsClosedOn24B156Mask` — pass
  - `testFailsClosedOnDisagreeingMapWrapperTargets` — pass
  - `testFailsClosedOnMissingSecondExternalAllocate` — pass
  - `testFailsClosedOnCorruptedPreImage` — pass
  - `testResolvesAll5ExactRecordsOnReal22H390Kernelcache` — pass (exact 5 offsets inside `com.apple.kernel.__TEXT_EXEC,__text` `0x00e4_4000..<0x0162_9bcc`, 0 overlaps with active 964-record `boot-kernel.json`, guarded apply + idempotent re-resolve/re-apply)
  - `testFailsClosedOnReal24B156Kernelcache` — pass
  - `testNonHybridBootWithSEPRemains274Records` — pass (`274`)
- Note: Full `make check` / `make integration` were not run because no shared wiring, CLI, or Python files were modified. `probe_sp` live execution could not run (`SSH_EXIT=255`).

---

## 7. Hardware-Unverified Items & Smallest Discriminating Tests

1. **Live `probe_sp` pre-fix confirmation:** SSH returned `SSH_EXIT=255` (`Connection closed by remote host`). Once SSH is reachable, transfer and `ldid -S` sign `probe_sp` to confirm `mach_vm_allocate(0x400001)` returns `4` pre-fix and `0` post-fix.
2. **Spotlight / `assetsd` / `maild` / `coreduetd` post-fix hardware check:** After coordinator wires `KernelHybridVMFlagsResolver` (`964 -> 969` standalone), rebuilds boot kernelcache, and reboots:
   - Watch `idevicesyslog` for `searchd` (`Can't open dataclass ... Not fully created` should drop to `0`), `assetsd` (`Drop search index failed` should stop looping), and `maild` (`CSIndexErrorDomain Code=-1000` should clear).
   - Confirm `0.indexIds` and `errorFile1/2/3` under the four Spotlight index directories transition to healthy index creation and `coreduetd` CPU normalizes.
3. **Unrelated VM allocation regressions:** Confirm normal app launch, SpringBoard, Safari WebKit, and repeat boot remain healthy after clearing bit 22 in the 5 `22H390` masks.
4. **Remaining open items:** `mach_port_construct` `0xf` root path, `MobileAsset` `com.apple.linguisticdata`, `InputUI` scene/timeout errors, `mapssyncd` CoreData `134100`, and prior-boot `AegirPoster`/`WeatherPoster` + current-boot `Discord-150427` pointer corruption.
