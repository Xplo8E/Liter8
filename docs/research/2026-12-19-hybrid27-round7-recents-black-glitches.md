# Hybrid iOS 27 Round 7: Recents Pure-Black Snapshots & App-Launch Visual Glitches

- **Date:** 2026-12-19
- **Track:** `recents-snap-r7` (Phase 1 read-only research; zero source files modified; all ephemeral device probes unlinked immediately after execution; `iproxy 2255` cleaned up on exit via `trap`)
- **Target:** `iPhone11,6` (`d331pap`, A12), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (`2,051`-record `boot-hybrid-sep` + `normal-hybrid-sep`, `kern.boottime` `19:39:52 +07`, `RootHide` `.jbroot-<HEX>`)
- **Reported symptoms:**
  - **(a)** Moving an app to Recents, opening another app, then returning to Recents renders the previous app's snapshot as pure black (multiple apps).
  - **(b)** Opening apps still shows brief visual glitches.

---

## Executive Summary

| Symptom | Root Cause / Status | Evidence Level |
| --- | --- | --- |
| **(a) Recents shows pure black app snapshots** | **100% of `sceneID:*` App Switcher `.ktx` files (`41/41`) are `0` bytes on disk.** `24B156` `SplashBoard` calls `open(O_WRONLY\|O_CREAT\|O_TRUNC)` followed by `fcntl(fd, F_SETPROTECTIONCLASS, 2)` (`CompleteUnlessOpen`, Class B) for `sceneID:*` snapshots (`contentType == 0`). On this unencrypted `/private/var` volume (`pc=0`), `22H390` `apfs.kext` rejects classes `0`, `1`, and `2` with **`EINVAL` (`errno=22`)** while silently accepting classes `3..7` (`ret=0`). `SplashBoard` logs the error and calls `close(fd)` without writing or unlinking, leaving permanent `0`-byte `.ktx` files. Launch images (`{DEFAULT GROUP}`, `43/43`) pass class `3` (`CompleteUntilFirstUserAuth`) and write full `3,457,048`-byte ASTC ATX files. | **Proven** on live filesystem (`41/41` `0` B vs `43/43` `3,457,048` B), live `fcntl`/`open_dprotected_np` probes, and `24B156` `SplashBoard` + `22H390` `apfs.kext` disassembly. |
| **(b) Brief visual glitches on app launch** | **`IOSurfaceShared` (`0xd0` stride) and `IOSurfaceTransaction` (`trap[10..12]` / `sel[57..59]`) are both healthy live on the `2,051`-record boot** (`nNil=0, nTiled=0, nBadCast=0`; `append/query/signal/prune` all `0x0`; `0` `IOSurfaceQueryTransactionList` faults). Direct remaining contributor is Problem **(a)** (loading `0`-byte `sceneID:*.ktx` fails and flashes black; `29/43` `{DEFAULT GROUP}` launch images are solid black). Secondary unverified contributors: missing A12 `g11p` slice in `QuartzCore.framework/default.metallib` (`default.pipelinelib/` still absent) and `KernelHybridIOMFBResolver` zeroed `SwapEnd` `[0x352..0x513]`. | Live probes (`r7_iost_probe5`, `r7_shared_chk`), live `idevicesyslog` (`5s`), `24B156` `IOSurface.framework` disassembly. Visual launch transition frames remain **unverified** (read-only / locked). |

---

## 1. Live Device Snapshot Audit (`SplashBoard`)

Scanning `/private/var/mobile/Library/SplashBoard/Snapshots/` (unredirected stock apps via `/bin/ls`), `<jbroot>/var/mobile/Library/SplashBoard/Snapshots/` (RootHide apps), and `/var/mobile/Containers/Data/Application/*/Library/SplashBoard/Snapshots/` (container apps) found **`84` `.ktx` files total** with a **100% bimodal size split**:

- **`41 / 41` files are `0` bytes (`Blocks: 0`, `flags=0x0`, `pc=0`, `xattr_len=0`, mode `0644`):**
  - Every single `sceneID:*` (and `SPUISearchViewSceneIdentifier`) App Switcher snapshot, across both stock apps and RootHide apps, spanning `Dec 16..19`:
    - `com.opa334.TrollStoreLite/sceneID:.../FF35AE2D...@3x.ktx` (`Dec 19 22:31:00.209487449`, `Birth == Modify == Change == Access` to the nanosecond)
    - `wiki.qaq.irisin/sceneID:.../` (`2` files, `Dec 19 22:28:41.99` & `.09`)
    - `wiki.qaq.iGhostVT/sceneID:.../` (`2` files, `Dec 19 22:26:30.86` & `.95`)
    - `com.apple.mobilesafari/sceneID:.../` (`2` files, `Dec 19 22:20:46.26`)
    - `com.apple.DocumentsApp/sceneID:.../` (`2` files, `Dec 19 22:20`)
    - `com.apple.Preview/sceneID:.../` (`2` files, `Dec 19 22:18`)
    - `com.apple.games/sceneID:.../` (`2` files, `Dec 19 22:17`)
    - `com.apple.Spotlight/SPUISearchViewSceneIdentifier/600E793C...@3x.ktx` (`Dec 19 21:16`)
    - `com.apple.mobilecal/sceneID:.../` (older `Dec 16..18` files, also all `0` B)
- **`43 / 43` files are `3,457,048` bytes (`Blocks: 6760`, `flags=0x0`, `pc=0`, `xattr_len=0`, mode `0644`):**
  - Every single `{DEFAULT GROUP}` launch-image snapshot (e.g., `com.apple.freeform` `Dec 19 22:30:42`, `com.apple.camera` `15:06`, `com.apple.mobileslideshow` `13:47`, `wiki.qaq.umbra.patcher` `21:21`, `com.apple.weather`, `com.apple.Maps`, `org.coolstar.SileoStore`).
  - Header verified: valid uncompressed `AAPL\r\n\x1a\n` `HEAD` ATX container (`1242 x 2688`, `0x4da x 0xa80`, `ASTC 4x4`, `kCGImagePropertyASTCBlockSize = 68 (0x44)`, `UseLZFSE = NO`).
  - Payload SHA-256 across all `43` files: `14` have distinct/non-black content (`com.apple.weather` blue gradient `1f 1f 64 64 f1 f1 ff ff`, `com.apple.Maps` dark gray `2c 2c 2e 2e 30 30 ff ff`, `wiki.qaq.umbra.patcher`/`irisin`/`notes.3u`/`com.lemon.lvoverseas` solid white `ff ff ff ff ff ff ff ff`); `29` share identical solid-black ASTC void-extent payload `41712472e9a2...` (`fc fd ff ff ff ff ff ff 00 00 00 00 00 00 ff ff`, consistent with dark-mode launch screens on apps such as `Freeform`, `Safari`, `Files`, `Passwords`, `SileoStore`).
- **Ruled out:**
  - Disk full (`192 GiB` available on `/private/var`, `9%` used).
  - `UF_COMPRESSED` / `decmpfs` (`flags=0x0`, `Blocks: 0`, `xattr_len=0`).
  - `l8roothidehooks` redirection (`Safari`, `DocumentsApp`, `Preview`, `Games`, `MobileCal`, and `Spotlight` are stock apps in unredirected paths and all produce `0`-byte `sceneID:*` files).
  - `ASTC` encoding (`dataForImage:withFormat:` produces valid color gradients for Weather, gray for Maps, white for Irisin/Patcher/3u/CapCut).
  - `AppleFSCompression` (`saveData:forSnapshot:` falls back to uncompressed `write()` at `0x2b426dddc..0x2b426de04`, explaining why all `43` `{DEFAULT GROUP}` files are uncompressed `Blocks: 6760`, `flags=0x0`; note `AFSC(cls=3, async=1)` returned `s=NULL, errno=20` in our synthetic probe whereas `async=0` succeeded with `flags=0x20`).

---

## 2. Exact Primary Root Cause of (a)

### 2.1 `24B156` `SplashBoard.framework` (`dyld_shared_cache_arm64e.69`, UUID `BCD47B5E-F88A-378D-928E-ED57CD1B80C2`)

In `-[XBApplicationSnapshotManifestImpl _imageAccessQueue_saveData:forSnapshot:]` (`0x2b426d968`, subcache `.69` `vm=0x2b0400000..0x2b80c0000`, `fileoff 0x3e6d968`):

```asm
0x2b426da48:  5280e021   mov   w1, #0x701               ; O_WRONLY | O_CREAT | O_TRUNC (mode 0666)
0x2b426da4c:  94fa0689   bl    j__open                  ; creates 0-byte .ktx file (0644)
0x2b426da58:  aa0003f8   mov   x24, x0                  ; fd
0x2b426da60:  94f69b3c   bl    [snapshot contentType]
0x2b426da64:  97ffe670   bl    _XBApplicationSnapshotContentTypeMaskForContentType
0x2b426da68:  f27f041a   ands  x26, x0, #0x6            ; 0 for SceneContent; !=0 for launch images
0x2b426da6c:  52800048   mov   w8, #0x2                 ; Class B (CompleteUnlessOpen)
0x2b426da70:  9a880508   cinc  x8, x8, ne               ; Class C (3) when (mask & 6) != 0
0x2b426da74:  f90003e8   str   x8, [sp]
0x2b426da78:  aa1803e0   mov   x0, x24                  ; fd
0x2b426da7c:  52800801   mov   w1, #0x40                ; F_SETPROTECTIONCLASS
0x2b426da80:  94fa1350   bl    _fcntl_stub
0x2b426da84:  3100041f   cmn   w0, #0x1
0x2b426da88:  54000cc0   b.eq  loc_2b426dc20            ; logs "Failed to call fcntl on fd for %@: (%s)"
                                                        ; -> 0x2b426de98: close(fd) (NO write, NO unlink!)
```

When `fcntl` returns `-1`, `saveData:forSnapshot:` logs the failure, closes `fd` without unlinking, and returns `NO` — leaving a `0`-byte `.ktx` file (`Birth == Modify == Change`) on disk. `x26` is also reused later at `0x2b426de14..0x2b426de3c` to pass `APFS_PURGEABLE` flags (`0x10804` when `x26 == 0`, else `0`) to `ffsctl(fd, 0xc0084a44 /* APFSIOC_MARK_PURGEABLE */, ...)`.

### 2.2 Live Protection-Class Behavior on Unencrypted `/private/var` (`r7_cp_probe`)

Running `fcntl(fd, F_SETPROTECTIONCLASS, cls)` and `open_dprotected_np(..., cls, ...)` for `cls = 0..7` on the live `22H390` kernel (`pc=0`, unencrypted `/private/var`):

```text
fcntl(F_SETPROTECTIONCLASS, 0) => ret=-1 err=22(EINVAL)    open_dprotected_np(cls=0) => fd=-1 err=45(ENOTSUP)
fcntl(F_SETPROTECTIONCLASS, 1) => ret=-1 err=22(EINVAL)    open_dprotected_np(cls=1) => fd=-1 err=45(ENOTSUP)
fcntl(F_SETPROTECTIONCLASS, 2) => ret=-1 err=22(EINVAL)    open_dprotected_np(cls=2) => fd=-1 err=45(ENOTSUP)
fcntl(F_SETPROTECTIONCLASS, 3) => ret=0  err=0             open_dprotected_np(cls=3) => fd=3  err=0
fcntl(F_SETPROTECTIONCLASS, 4) => ret=0  err=0             open_dprotected_np(cls=4) => fd=3  err=0
fcntl(F_SETPROTECTIONCLASS, 5) => ret=0  err=0             open_dprotected_np(cls=5) => fd=3  err=0
fcntl(F_SETPROTECTIONCLASS, 6) => ret=0  err=0             open_dprotected_np(cls=6) => fd=3  err=0
fcntl(F_SETPROTECTIONCLASS, 7) => ret=0  err=0             open_dprotected_np(cls=7) => fd=3  err=0
```

- On `22H390` `com.apple.filesystems.apfs` (`icp_chclass` `0x3012944`, helper `0x3006658`/`0x300670c`), classes `1` (`Complete`) and `2` (`CompleteUnlessOpen`) take a stricter gate (`sub w8, w20, #3; cmn w8, #2; b.hs 0x3c`) than class `3`, returning `EINVAL` even for `uid=0` on this unencrypted Data volume, whereas classes `3..7` succeed as no-ops (`got=0`).
- Therefore: **every `sceneID:*` App Switcher snapshot (`protClass = 2`) fails immediately after `open()`, leaving a `0`-byte `.ktx` file on disk.** Once SpringBoard switches to another app and discards the live scene snapshot, Recents tries to load the `0`-byte `.ktx` file, fails, and renders pure black.
- Conversely, every `{DEFAULT GROUP}` launch-image snapshot (`protClass = 3`) succeeds and writes `3,457,048` bytes.

---

## 3. Problem (b) & Cross-Track GPU / `IOSurface` Verification

Verified **healthy live** on the `2,051`-record boot (all probes deleted immediately after running):

1. **`KernelHybridIOSurfaceTransactionResolver` (`634` records) — PASS (`r7_iost_probe5`):**
   - `append w=1 (val=7), r=0 (val=9)` -> `qry len=2 full=2 sel=2` (`t0: val=7 w=1 | t1: val=9 w=0`).
   - `excludeR len=1 | excludeW len=1`.
   - `sig(mode=2, 7) = 0x0, sv=7`, `prune = 0x0 -> post_len=1`.
   - `sig(mode=0, 9) = 0x0, sv=9`, `qry(prune=1) len=1 -> q_after_len=0`.
   - Also confirmed `24B156` `_IOSurfaceClientSignalEvent` (`0x1c350d5fc`) passes `(surfaceID, mode, port, value)` to `IOConnectTrap4(0xa)`, matching `KernelHybridIOSurfaceTransactionResolver.swift:2341` (correcting the transposed prose line in `docs/research/2026-12-19-hybrid27-round6-ui-compositor.md:56`).
2. **`KernelHybridIOSurfaceSharedResolver` (`77` records) — PASS (`r7_shared_chk`):**
   - `20` consecutive `128x128 BGRA` `IOSurface`s (`kIOSurfacePixelSizeCastingAllowed = @YES`): **`nNil=0, nTiled=0, nBadCast=0`**. (Round 6's ~10% `nil` texture / `allowCast=0` skew is gone.)
3. **Live `idevicesyslog` (`5s` idle) & CrashReporter:** `0` `IOSurfaceQueryTransactionList` faults, `0` `SpringBoard`/`backboardd` `.ips` crashes on current boot (matching `@proactive-audit-r7` #20).

**Remaining contributors to app-launch transition glitches:**
- **Confirmed:** Problem **(a)** (`0`-byte `sceneID:*.ktx` causes launch/resume placeholder loads to fail and flash black; `29/43` `{DEFAULT GROUP}` launch images are solid black).
- **Secondary / unverified:**
  - `QuartzCore.framework/default.metallib` lacks an A12 (`g11p`) precompiled slice (`default.pipelinelib/` and `com.apple.RenderBox/` still absent per `#20`), causing first-use AIR JIT stalls.
  - `KernelHybridIOMFBResolver` zeroes `SwapEnd` bytes `[0x352..0x513]` except `0x3f0` and `0x50c..0x50f` (Round 6 §3.1 parity gap).
  - `KernelHybridIOSurfaceTransactionResolver` `poolCapacity = 384` / `maxPerSurface = 32` was not stress-tested under concurrent multi-app animations (no `kIOReturnNoResources` observed).
  - Visual launch-transition frames could not be captured interactively in read-only Phase 1; re-test after Problem **(a)** lands.

*(Cross-track note for `@weather-metal-fix` and `@photos-thumbs-fix`: live `IOSurfaceShared` (`nNil=0, nTiled=0, nBadCast=0`) and `IOSurfaceTransaction` (`append/query/signal/prune`) are both healthy on the `2,051`-record boot, so Weather/Photos pure-black rendering is NOT caused by a broken `IOSurfaceShared` stride or `IOSurfaceTransaction` shim.)*

---

## 4. Proposed Phase 2 Fix Plan

### Option Comparison (for `@coordinator` selection)

| Option | Layer | Scope & Pros | Tradeoffs / Cons |
| --- | --- | --- | --- |
| **Option A (Recommended)** | **`SplashBoard` in `dyld_shared_cache_arm64e.69`** (`dsc-unencrypted-splashboard-protclass`) | Minimal 2-instruction semantic patch at `0x2b426da6c..0x2b426da70` (`fo 0x3e6da6c..0x3e6da70`): `mov w8, #2; cinc x8, x8, ne` -> `mov w8, #3; nop` (plus `.69` `CS_CodeDirectory` SHA-256 page hash update). Preserves `contentType` and `x26` (`APFSIOC_MARK_PURGEABLE`). Fixes all `SplashBoard` consumers (`SpringBoard`, `splashboardd`, `CoverSheet`) for both rootless and RootHide, with **zero** `TweakInject` dependency and **zero** kernel guard weakening. Follows `DyldSharedCacheA12VAMaskResolver` / `DyldSharedCacheA12BasebandBootStrategyResolver` pattern. | Syncs one additional `125 MiB` DSC subcache (`.69`) on fresh install / transplant. Does not affect non-`SplashBoard` callers of `F_SETPROTECTIONCLASS(1/2)`. |
| **Option B** | `SpringBoard`-only ObjC hook on `-[XBApplicationSnapshotManifestImpl _imageAccessQueue_saveData:forSnapshot:]` | Zero `125 MiB` `.69` sync; runtime-gated on `fcntl(F_SETPROTECTIONCLASS, 2) == -1 && errno == EINVAL` (no-op on encrypted volumes). | Must duplicate `saveData:forSnapshot:` file creation / `AFSC` / `write()` / `ffsctl` / logging logic; depends on `lhook` injection (not active if tweaks are disabled); misses `splashboardd`/`CoverSheet`. |
| **Option C** | `22H390` `com.apple.filesystems.apfs` (`!fs_is_content_protected(apfs)`) | Fixes every process calling `F_SETPROTECTIONCLASS(1/2)` or `open_dprotected_np(1/2)` on unencrypted `/private/var` (matching APFS's existing no-op for classes `3..7`), zero `.69` sync. | Alters kernel protection-class return semantics system-wide on unencrypted volumes (callers checking `F_SETPROTECTIONCLASS(1/2)` failure as a signal of missing encryption would see `0`). Must never affect encrypted volumes. |

### Exact Files for Phase 2 (Option A)

1. **New resolver:** `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheSplashBoardProtClassResolver.swift`
   - Semantically locate `SplashBoard` inside `.69`, locate `-[XBApplicationSnapshotManifestImpl _imageAccessQueue_saveData:forSnapshot:]` via `F_SETPROTECTIONCLASS` (`mov w1, #0x40`) + `_XBApplicationSnapshotContentTypeMaskForContentType` + `ands x26, x0, #0x6` + `mov w8, #2; cinc x8, x8, ne` (unique match, clean vs already-applied check, no fixed offsets), rewrite to `mov w8, #3; nop`, and update the matching `CS_CodeDirectory` SHA-256 page slot.
2. **New tests:** `Tests/Liter8CoreTests/Resolvers/Userland/DyldSharedCacheSplashBoardProtClassResolverTests.swift` (synthetic `.69` + negative tests for missing/duplicate anchor, wrong pre-image, idempotency, and `CS_CodeDirectory` verification).
3. **CLI wiring:** `Sources/Liter8CLI/Support.swift`, `Sources/Liter8CLI/PatchCommands.swift`.
4. **Fresh-install integration:**
   - `scripts/hybrid_rootfs.py` (add `DSC_SUBCACHE_69_NAME` / `DSC_SPLASHBOARD_PROTCLASS_RECORDS_NAME` mirroring `dsc-a12-baseband-boot-strategy`).
   - `device/sshrd_hybrid_transplant.sh` (sync & verify patched `.69` alongside `.01` / `.19`).
   - Update `Tests/hybrid-rootfs-tests.py` and `Tests/hybrid-provision-tests.py`.

### Discriminating Post-Fix Verification (Phase 2)

1. Remove existing `0`-byte `sceneID:*.ktx` snapshots (or overwrite by switching apps), launch `Safari` -> switch to `Files` -> switch to `Settings` -> open Recents: verify every `sceneID:*.ktx` on disk is **`> 0` bytes (`3,457,048` B or compressed `flags=0x20` with non-zero logical size)** and contains non-black `AAPL` ATX image data, and verify Recents renders real app thumbnails.
2. Re-test app launch transitions from Home Screen and Recents to confirm whether Problem **(b)** resolves completely or leaves residual `QuartzCore` `default.metallib` JIT / `IOMFB` glitches.

*(Sensitivity check: no ECIDs, UDIDs, serial numbers, tickets, pairing records, or credentials are included in this report.)*
