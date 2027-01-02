# Round 12: Apple Music lossless `-42650` and the hybrid lock-state hypothesis

> **Status update (2026-12-30):** Fixed and hardware-verified in Round 15 (`79c4abf`) via `KernelHybridFairPlayAOCPQueryResolver` bridging opcode `0x708616208c871d43` to honest non-AOCP status `0x8b7c14b14a36d434` (`0` `-42650`/`-4275x` hits in `oslog --info`). See [ROUND15_FAIRPLAY_AOCP_QUERY](ROUND15_FAIRPLAY_AOCP_QUERY.md). Historical Round 12 notes follow below.

Date: 2026-12-23
Repo HEAD: `fa64ed6` working tree (research only; no source edits)
Device: iPhone XS Max (`iPhone11,6`, `d331pap`, A12), iOS 27.2.1 (`24B156`) userland on the `22H390` hybrid boot chain (`Darwin 24.6.0`, `xnu-11417.140.69.706.66~1`), RootHide (`<jbroot>`).
Access: read-only SSH (`tools/sshdev`), read-only host log archives from the 2026-12-21 lossless attempt (`/tmp/l9/arch2.logarchive`, extracted into `/tmp/r12logs/fpwin.txt`), captured boot logs (`/tmp/r12logs/osl_full3.txt`, `/tmp/r12logs/osl_live.txt`), mounted `24B156` rootfs (`/tmp/r12logs/os24`), `24B156` shared-cache extracts (`/tmp/r12logs/dsc_extract`), and the `22H390`/`24B156` `AppleSEPKeyStore` disassembly already in `/tmp/aks-sel43`.

Read alongside: [ROUND11_MUSIC_FAIRPLAY_42650.md](./ROUND11_MUSIC_FAIRPLAY_42650.md), [ROUND10_MUSIC_LOSSLESS_FP.md](./ROUND10_MUSIC_LOSSLESS_FP.md), [ROUND10_MUSIC_PKD_DISASS.md](./ROUND10_MUSIC_PKD_DISASS.md), [ROUND9_MUSIC_LOSSLESS.md](./ROUND9_MUSIC_LOSSLESS.md), [ROUND12_CRYPTEXD_DEVICE_LOCKED.md](./ROUND12_CRYPTEXD_DEVICE_LOCKED.md), [2026-12-19-hybrid27-aks-sel17.md](./2026-12-19-hybrid27-aks-sel17.md), [ROUND9_DEEP_AKS_SEL43.md](./ROUND9_DEEP_AKS_SEL43.md).

## 1. Verdict

**Status: ISSUES (hypothesis disproven for the lock-state path; the `-42650` root cause remains narrowed, not solved).**

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| 1 | The Music lossless `-42650` failure is **not** caused by the AMFI/kernel lock-state failure seen on `cryptexd` trust-cache loads. No FairPlay-lossless binary queries MobileKeyBag lock state, no MKB/AKS failure appears in the failing transaction, and the userland AKS shim already provides the stock no-PIN unlocked state (`MKBDeviceUnlockedSinceBoot=1`, `MKBGetDeviceLockState=3 Disabled`, selector 7 = `0x04000006`, DER `sls=3`). | High (rules out a wrong-layer fix) | **root-caused (disproof)** |
| 2 | The lossless path does reach AppleKeyStore, but only through `lskdd` -> `dlopen("/usr/lib/libCoreKE.dylib")`; `libCoreKE` embeds an AppleKeyStore userland client with `aks_get_lock_state` (selector 7) and `aks_fairplay_wrap` / `_fairplay_generate_csk_internal` (selector 104). Selector 104 exists in both `22H390` and `24B156` dispatch tables, and no failed selector-7/17/35/104 call from `lskdd` appears in any captured log. | Medium | **narrowed** |
| 3 | In the captured lossless failure (08:25:56), the `-42650` is returned by MediaToolbox's FairPlay provider (`ojnLk5bGHv1gfF2B7KE62ErZzpg`) after `mediaplaybackd` XPCs to `com.apple.lskdd.xpc`, `lskdd` fetches one 20-byte asset from `fpassetmanagerd` and resolves a system-group container, then returns; the trigger state is still the stale persisted `EnhancedAudioSharedKeys/ic-key-*.dat` (mtime Dec 17 21:25, `renewalDate` Dec 18, unchanged on the new Dec 23 boot). | High | **narrowed (unchanged from R9-R11)** |
| 4 | `cryptexd`/AMFI lock-state failure is real but separate: kernel `deviceUnlocked()` queries kernel-side AKS extended lock state (`AKSKernelServices`), which returns `0xe00002f0`, failing AMFI trust-cache load only. `[ROUND12_CRYPTEXD_DEVICE_LOCKED.md](./ROUND12_CRYPTEXD_DEVICE_LOCKED.md)` owns that root cause and fix; it does not touch the Music path. | High (separate path) | **root-caused by sibling slice** |

No source change is proposed for the lock-state layer.

## 2. Hypothesis under test

> "On this hybrid the kernel/AKS reports the device as LOCKED to cryptexd even while it is unlocked (`load trust cache: 0xe00002d8 ... device is locked`, `initial unlock state: 1`). Lossless (ALAC/FairPlay streaming key, `lskdd` / `fairplayd` / `ic-key`) fails for the same lock-state reason."

The hypothesis has three testable parts: (a) do the lossless-path processes query lock state at all; (b) does any AKS/MKB lock-state query fail during a lossless attempt; (c) is the userland lock-state value non-stock/wrong for FairPlay.

## 3. Evidence

### 3.1 The lock-state failure is confined to AMFI's kernel trust-cache gate [LOG][STATIC]

Captured boot log (`/tmp/r12logs/osl_full3.txt`, lines 3835-3840; `/tmp/r12logs/osl3.txt`):

```text
22:11:37 cryptexd[28159]: load trust cache: 0xe00002d8 [6: Device not configured]
22:11:37 cryptexd[28159]: com.apple.MobileAsset.DDI: failed to load trust cache: device is locked
22:11:37 cryptexd[28159]: com.apple.MobileAsset.DDI: initial unlock state: 1
22:11:37 kernel_task[0]: static IOReturn AppleMobileFileIntegrityUserClient::loadTrustCache(...): PID 28159 is requesting a trust cache load
22:11:37 kernel_task[0]: boolean_t deviceUnlocked(bool *): error -536870160 when querying AKS for extended lock state, failing.
22:11:37 kernel_task[0]: loadTrustCacheWithExternalManifest: loading trust caches disallowed by system state
```

- `-536870160 = 0xe00002f0` (`kIOReturnNotFound`), the SEPOS `-3` translation already documented for `22H390` `AppleSEPKeyStore` in `2026-12-19-hybrid27-aks-sel17.md`.
- The only caller of the failing query is AMFI's `deviceUnlocked()` in the trust-cache load path (sibling report `ROUND12_CRYPTEXD_DEVICE_LOCKED.md`, section 2-3). No other caller or error site appears in the captured logs.
- The same captures never show this line at the Music key failure; `deviceUnlocked` occurs at 22:00:48, 22:09:14, 22:11:37 (cryptexd/DDI trust-cache attempts) only.

### 3.2 Userland lock state is the stock no-PIN unlocked state, not a hybrid lock [LOG][STATIC]

```text
osl_full3.txt:4115793  UserEventAgent[32]: deviceUnlockedSinceBoot 1, MKBDeviceUnlockedSinceBoot 1, deviceLockState 3, deviceIsUnlocked 0
osl_full3.txt:197805   searchd[208]: [LOCK] MKBGetDeviceLockState returned ret:3 Disabled
```

- The shipped kernel shim (`KernelAKSSelector7PassthroughResolver`) answers selector 7 with scalar `0x04000006` (`noPin | beenUnlocked`) and selectors 17/35 with the captured live A12 SEPOS 120-byte DER (`bh=0, sls=3 kMobileKeyBagDisabled, ss=0x04000006 noPin|beenUnlocked`) (`Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift:105-140`). This DER was captured from a real unlocked no-PIN keybag per its own comment, so `ret:3 Disabled` is a stock no-passcode state, not a hybrid lock misreport.
- `iTunesCloud` logs `deviceUnlocked=1` in its startup check (`ICDServer ... Can complete startup sequence [YES] - deviceUnlocked=1 - deviceSetupComplete=1`, `/tmp/r12logs/osl_full3.txt`).
- Therefore, for every userland lock-state consumer on this boot, the phone appears as an unlocked no-PIN device.

### 3.3 Which lossless-chain components link or import lock-state APIs [STATIC]

Commands run against the mounted `24B156` rootfs and the `24B156` DSC extracts:

```sh
nm -u <binary> | grep -iE "MKB|KeyBag|LockState|DeviceLock|AKS|AppleKeyStore"
```

| Binary (`24B156`) | MKB / lock-state / `aks_*` imports |
| --- | --- |
| `usr/libexec/lskdd` | none (only `_pthread_rwlock_unlock`) |
| `usr/sbin/fairplayd.H2` | none |
| `usr/lib/libCoreLSKD.dylib` | none |
| `usr/lib/libCoreFP.dylib` | none |
| `usr/libexec/mediaplaybackd` | none |
| `usr/libexec/adid` | none |
| `usr/libexec/fpassetmanagerd` | none |
| `usr/libexec/fairplaydeviceidentityd` | none |
| `usr/sbin/absd` | none |
| `MediaToolbox`, `CoreMedia`, `AVFCore`, `MediaPlayer`, `MediaPlaybackCore`, `MediaServices` (DSC extracts) | none |
| `/rootfs/Applications/Music.app/Music` (offset-free string scan on device) | 0 occurrences of `_MKBGetDeviceLockState`, `_MKBDeviceUnlockedSinceBoot`, `MobileKeyBag`, `_aks_fairplay_wrap`, `libCoreKE`, `libCoreFP`, `libCoreLSKD` |
| `iTunesCloud.framework` | **imports `_MKBGetDeviceLockState`, `_MKBDeviceUnlockedSinceBoot`, `_MKBDeviceFormattedForContentProtection`** |
| `itunescloudd` | none (does not link MobileKeyBag; its `ICDServer ... deviceUnlocked` line is in the daemon binary, so the MKB call comes through the iTunesCloud framework) |

`MediaToolbox` references `libCoreFP`, `libCoreLSKD`, `FigPKDKeyManager` (dlopen-style strings) but 0 occurrences of `MobileKeyBag` / `MKBGetDeviceLockState` / `AppleKeyStore`.

iTunesCloud's MKB imports are real but only observable at ICDServer startup (`deviceUnlocked=1`) and device-info gating; no MKB-related log line appears in the 08:25:46-08:26:14 window (`/tmp/r12logs/fpwin.txt`: 0 lines containing `MobileKeyBag` or `MKBGetDeviceLockState`). Their exact call sites in `iTunesCloud.framework` were not mapped (the extracted DSC image carries undefined symbol rows but no resolvable call stubs; see Limits).

### 3.4 The failing transaction itself shows no lock-state/AKS failure [LOG]

Decoded `log show --archive /tmp/l9/arch2.logarchive` for 2026-12-21 08:25:45-08:26:15 (`/tmp/r12logs/fpwin.txt`):

```text
08:25:56.068 mediaplaybackd[4284]: ckg_createProtectorForSharedMovieID: created <FigPKDPKDCPEProtector>
08:25:56.083 mediaplaybackd[4284]: keyManager_setPropertyForEntryInternal: ... use offline key:1
08:25:56.083 mediaplaybackd[4284]: PKDKeyManagerGetKeyRequestStateAndID: keyRequestState:1 keyRequestID:0 err:0
08:25:56.083 mediaplaybackd[4284]: keyManager_setPropertyForEntryInternal: ... set packaged offline key:0xce9dec000
08:25:56.086 mediaplaybackd[4284]: [com.apple.han] ojnLk5bGHv1gfF2B7KE62ErZzpg called with param0: '<cert blob>'
08:25:56.090 mediaplaybackd[4284]: activating connection: ... name=com.apple.lskdd.xpc
08:25:56.137 launchd[1]: Successfully spawned lskdd[5954] because ipc (mach)
08:25:56.207 fpassetmanagerd[4278]: New XPC connection request
08:25:56.215 fpassetmanagerd[4278]: Serving asset <private>...: 20 bytes
08:25:56.228 lskdd[5954]: container_system_group_path_for_identifier (class=13, euid=501)
08:25:56.236 lskdd[5954]: container_system_group_path_for_identifier: success
08:25:56.264 lskdd[5954]: activating connection: ... name=com.apple.analyticsd
08:25:56.265 mediaplaybackd[4284]: [com.apple.han] ojnLk5bGHv1gfF2B7KE62ErZzpg returned with status: -42650, param4: 0x0
08:25:56.265 mediaplaybackd[4284]: keyManager_createMovieIDInternal: created movieId 0 err=-42650
08:25:56.265 mediaplaybackd[4284]: ck_logProcessResponseFailed: Failed to process FigContentKeyResponse ... (error = -42650)
```

- Kernel `AppleSEPKeyStore` `"12674":<pid>: operation failed (sel: N ret: R)` lines in that window: **21 lines, all `sel: 43 ret: e00002e2` from pid 270 (`ctkd`, attestation) — zero from `lskdd` (pid 5954), zero `sel: 7 / 17 / 35 / 104`.**
- Across the larger captures (`/tmp/l9/all.txt`, `/tmp/r12logs/osl_full3.txt`, `/tmp/r12logs/osl_live.txt`, `/tmp/r12logs/fpwin.txt`), failed `AppleSEPKeyStore` selectors are only `43` (ctkd), `31` (profiled), `49`, `107`, `142`; `sel: 104` occurs **0 times**. The dispatcher sets the log-enable flag `w26=1` by default (`22H390` `0xfffffff00935a450`), so a failed selector-104 call from `lskdd` would surface as a pid-5954 line.
- Current boot (started 09:36, `kern.boottime` `1797993413`): `EnhancedAudioSharedKeys/ic-key-<redacted>.dat` is still 5140 bytes, mtime Dec 17 21:25, and a live 8-second `l8oslog --debug` capture (`/tmp/r12logs/live_cap_music.txt`) contains 0 lines matching `MKB|AppleSEPKeyStore|FigPKD|lskdd|fpasset|createMovieID|42650`.

### 3.5 `lskdd` -> `libCoreKE` AKS surface (why a lock-state link is not impossible, but unobserved) [STATIC]

- `usr/libexec/lskdd` does not link `libCoreKE` (`otool -L`), but contains the strings `/usr/lib/libCoreKE.dylib`, `IWvA5fm4IwMS88oQXDANCS`, `JY0DfiUyFiVcNw89R4t` (i.e. it loads the two opaque exports at runtime).
- `usr/lib/libCoreKE.dylib` (`24B156`, 23,989,760 B; `22H390`, 31,188,256 B) embeds an AppleKeyStore client static library: strings include `AppleKeyStore_libs` source paths, `IOService:/IOResources/AppleKeyStore`, `aks_get_lock_state`, `aks_fairplay_wrap`, `_fairplay_generate_csk_internal`, plus the `aks_*` family.
- Disassembly (`r2`, `24B156`):
  - `0x159a454` (`aks_get_lock_state` error label at `0x1685536`) does `mov w1, #7` and calls `IOConnectCallMethod` at `0x159a48c` -> selector 7.
  - `0x159f5b0` (`aks_fairplay_wrap`) and `0x159f674` (`_fairplay_generate_csk_internal`) both pass `mov w1, #0x68` (`104`) to `IOConnectCallMethod` (`0x159f618`, `0x159f6dc`); at `0x159f5b0` the call helper is `0x1594b04` (sets `x4/x5/x6/x7` then tail-branches to `IOConnectCallMethod`).
- Kernel dispatch tables: selector 104 exists in both builds — `22H390` `0x935afc0`, `24B156` `0x912fe54` (`sel 7`: `0x935c214`/`0x912e3b0`, `sel 17`: `0x935cf38`/`0x912dfd4`, `sel 35`: `0x935cf30`/`0x912dfcc`, from `/tmp/aks-sel43/jt.py` and `jt24b.py`). So `libCoreKE` requesting selector 104 is not an unsupported-selector bug on the hybrid.
- I cannot prove statically whether the obfuscated `libCoreKE` exports actually call `aks_get_lock_state` (selector 7) on the lossless path; those two functions are in the obfuscated region and the `aks_*` table is a static-library symbol table, not a runtime call list. What the logs do prove is that no AKS external-method failure occurred from `lskdd` during the attempt.

## 4. Root cause / interpretation

1. **The lock-state hypothesis is disproven for Music lossless.**
   - The AMFI `deviceUnlocked()` failure is a kernel-side query to `AKSKernelServices` used only to gate trust-cache loads. The FairPlay/lossless path never calls AMFI trust-cache load and never calls `AKSKernelServices`.
   - No FairPlay/lossless daemon or framework links MobileKeyBag or otherwise queries `MKBGetDeviceLockState`; the only imported MKB consumer (`iTunesCloud.framework`) sees the normal value (`deviceUnlocked=1`, lock state 3 Disabled = stock no-passcode) and logs no MKB error around the failure.
   - Userland AKS state is already the stock no-PIN unlocked value from the shipped selector-7/17/35 shim (`0x04000006`, `sls=3`), so there is no "reports locked while unlocked" discrepancy visible to userland FairPlay code.
   - In the failing transaction the error is returned while `lskdd` is processing a normal asset/container request; no failed AKS selector is logged for `lskdd` (only unrelated `ctkd` selector 43).

2. **The `-42650` failure remains on the FairPlay packaged-offline-key path**, as Round 10-11 established: `mediaplaybackd` -> `MediaToolbox` `FigPKDKeyManager` (`use offline key:1`, `packaged offline key`) -> `ojnLk5b...` -> `lskdd` -> `-42650`; the stale `EnhancedAudioSharedKeys/ic-key-*.dat` is unchanged across boots (mtime 2026-12-17 21:25, `renewalDate` expired 2026-12-18) and is still the only persisted state on that path.

3. The `libCoreKE` AKS client (including selector-104 `aks_fairplay_wrap`) is real, but there is no evidence it failed on this hybrid. It could still be on the successful path or unused; a live capture during a reproduction with the filter below will settle whether selector 104 ever fails.

## 5. Proposed fix

**None at the lock-state/AKS layer.** Rationale:

- Changing the userland AKS shim values (e.g. forcing `sls=0` or another selector) would be a false fix: the current values match a stock no-PIN unlocked A12 SEPOS capture, and they are not shown to block FairPlay.
- Changing kernel AMFI `deviceUnlocked` is owned by `ROUND12_CRYPTEXD_DEVICE_LOCKED.md` (DeviceTree `/chosen/amfi-allows-trust-cache-load`), and it does not touch Music.
- Do not relax `KernelHybridAKSPassthroughResolver` or add a selector-104 pass-through on this evidence; a patch there would be speculative and could alter AKS security behavior for unrelated clients.

**Next action is a discriminating test, not a code change.**

## 6. Smallest discriminating on-device test (operator)

1. Start a live stream to a host file (read-only, ~2 min):
   ```sh
   ./tools/sshdev 'l8oslog --debug' > /tmp/r12logs/lossless_locktest.log 2>&1 &
   ```
2. Play one lossless Apple Music track until it fails/stalls (or plays).
3. Stop the background `ssh` (kill the local ssh process).
4. Filter:
   ```sh
   grep -aE "AppleSEPKeyStore\":12674:|deviceUnlocked|load trust cache|amfi|FigPKDKeyManager|createMovieID|42650|lskdd|fpassetmanagerd|MKBGetDeviceLockState|MKBDeviceUnlockedSinceBoot|ic-key" /tmp/r12logs/lossless_locktest.log
   ```
5. **PASS for the lock-state hypothesis (i.e. it was never the cause)** if the log shows the `keyManager_createMovieIDInternal ... err=-42650` chain and **no** `AppleSEPKeyStore":12674:<lskdd pid>: operation failed (sel: 104|7|17|35 ...)` and no `deviceUnlocked ... error -536870160`. Then the fault is in the FairPlay offline-key/asset/derivation path (`lskdd`/`libCoreKE`/`libCoreFP`), and the following data test is decisive:
   - With approval, move the single `/private/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-*.dat` aside and replay one lossless track. If it plays, the stale persisted key is confirmed as the trigger.
6. **If a `sel: 104` (or selector 7/17/35) failure appears from `lskdd`'s pid during the lossless attempt**, the AKS hypothesis is revived for that selector; capture the `ret:` code and the handle from the same log before changing any shim.

A quicker secondary check (no UI run needed) is that `MKBGetDeviceLockState` is already `ret:3 Disabled` and `MKBDeviceUnlockedSinceBoot=1` in the current boot log; those are stock no-PIN values and do not change with the Music attempt.

## 7. Regression risk

- No source change was made, so no regression risk from this slice.
- If a future change touches `KernelHybridAKSPassthroughResolver`/`KernelAKSSelector7PassthroughResolver` to "fix" Music, it would change lock-state answers for LocalAuthentication, SpringBoard, `coreauthd`, `searchd`, `profiled`, `securityd` and any other selector-7/17/35 caller; the current values are already stock-captured and the selector-43 (`ctkd` SEP refusal) rejection is a separate, SEP-enforced policy. Do not fold a selector-104 retry into that shim without a live failing `sel: 104` line.

## 8. Verification boundary

**Verified [HW] (live device, read-only):**
- Current boot starts 2026-12-23 09:36:53; `Music` pid 4204 is present; `ic-key-*.dat` still 5140 B, mtime Dec 17 21:25.
- 8-second live `l8oslog --debug` capture contains no MKB/AKS/FairPlay/lskdd/`-42650` lines while idle.

**Verified [LOG] (host decodes of prior captures):**
- The 08:25:56 failure chain, including `lskdd` spawn, the `fpassetmanagerd` 20-byte asset, container lookup and `-42650` return, with no failing `AppleSEPKeyStore` selector from `lskdd` (only 21 unrelated `sel: 43` lines from `ctkd`).
- Across all checked captures, failed `AppleSEPKeyStore` selectors are only 43/31/49/107/142; `sel: 104` never appears.
- `MKBGetDeviceLockState` returns 3 (`Disabled`), `MKBDeviceUnlockedSinceBoot = 1`, `itunescloudd`/ICDServer `deviceUnlocked=1`.

**Verified [STATIC] (24B156 rootfs + DSC extracts + 22H390/24B156 kext disassembly):**
- No MKB/lock-state/`aks_*` imports in `lskdd`, `fairplayd.H2`, `libCoreLSKD`, `libCoreFP`, `mediaplaybackd`, `adid`, `fpassetmanagerd`, `fairplaydeviceidentityd`, `absd`, `MediaToolbox`, `CoreMedia`, `AVFCore`, `MediaPlayer`, `MediaPlaybackCore`, `MediaServices`; `Music` app binary has zero MKB/`libCoreKE` strings.
- `iTunesCloud.framework` does import three MKB APIs; `itunescloudd` does not link MobileKeyBag.
- `lskdd` loads `/usr/lib/libCoreKE.dylib` (`IWvA5fm4IwMS88oQXDANCS`, `JY0DfiUyFiVcNw89R4t`); `libCoreKE` embeds AppleKeyStore_libs with `aks_get_lock_state` -> selector 7 (`0x159a454`) and `aks_fairplay_wrap`/`_fairplay_generate_csk_internal` -> selector 104 (`0x159f5b0`/`0x159f674`); both selectors exist in 22H390 and 24B156 `AppleSEPKeyStore` dispatch tables.
- Shipped selector-7/17/35 shim outputs (`0x04000006`, 120-byte DER with `sls=3`) are the captured stock unlocked no-PIN state.

**Not verified / unverified:**
- The semantic meaning of `-42650` in FairPlay status space; that remains unknown (Round 10-11).
- Whether `lskdd`/`libCoreKE` calls selector 7 (lock state) or selector 104 (fairplay wrap) at all on the lossless path (successful AKS calls leave no log; the obfuscated exports were not fully traced). The live capture in section 6 resolves whether selector 104/7 ever *fails*.
- Exact call sites of `iTunesCloud.framework`'s MKB imports (could not map the extracted DSC image's undefined-symbol call sites); only the startup log usage is observed.
- Whether moving the single `ic-key-*.dat` aside makes lossless play (needs operator write approval; not executed here).
- No reboot, no daemon restarts, no device writes, no key/certificate contents read or printed.

## Round 12 live capture (2026-12-23 10:54:52, operator-triggered lossless play)

Archive rebuilt from the device's `Persist/015f..0160`, `Special/017a..017c`, timesync and uuidtext, decoded with `log show --archive` (host copy `/tmp/r12logs/ll_show.txt`). [LOG]

- `Music` (`ICMusicContentKeySession`): `Requesting persistable content key ... skd://itunes.apple.com/P000000000/s1/e1`, then `isRenewal=NO`, then `Returning cached key ... renewalDate=Fri Dec 18 21:25:54 2026`. Music hands the Dec 17 `ic-key-*.dat` key to playback without renewing it, although its renewal date passed five days ago.
- `mediaplaybackd` (`FigPKDKeyManager`): `use offline key:1`, `set packaged offline key`, connects to `com.apple.lskdd.xpc`, and 132 ms later `ojnLk5bGHv1gfF2B7KE62ErZzpg returned with status: -42650` -> `keyManager_createMovieIDInternal ... err=-42650` -> `Key load FAILED`.
- No `AppleSEPKeyStore` failure, no `deviceUnlocked` / AMFI line, and no sandbox denial in the window: the lock-state hypothesis stays disproven.
- `lskdd` logs nothing itself. Its only side effect is an `AppleKeyServicesCRL2` metadata refresh that failed with `MADownloadNotConnectedToInternet` (Wi-Fi was re-associating; the Dec 21 failure had a successful CRL download and still returned -42650, so the CRL is not the cause).
- `ic-key-11711224381910920077d.dat` (5140 bytes) is still dated Dec 17 21:25.

Conclusion [INFER]: the failing input is the stale cached shared key. Music never refreshes it because it only renews on its own schedule, so every lossless play replays the same rejected key. Next discriminating test (operator-approved device change): move `ic-key-*.dat` to a backup, then play one lossless track on working Wi-Fi; Music must fetch a new key (`isRenewal` or a server request instead of `Returning cached key`). Restore the backup if the new key also fails.

## Round 12 key-file test (2026-12-23 11:17-11:22, operator-approved)

Moved `ic-key-11711224381910920077d.dat` aside, played one lossless track on Wi-Fi, captured `l8oslog --debug` live (`/tmp/r12logs/l2.txt`), then restored the file (same size, owner `mobile`, Dec 17 mtime). [HW][LOG]

- With no cached key, Music no longer logs `Returning cached key`; it builds an `ICSecureKeyDeliveryRequest` to fetch a fresh key from the server.
- To build that server request (the SPC, "server playback context"), `mediaplaybackd` calls the same obfuscated FairPlay entry `ojnLk5bGHv1gfF2B7KE62ErZzpg` with the same `30 82 04 CE` certificate, and it returns `-42650` again, before any network request is sent: `FigPKDCPECryptorCreateKeyRequest ... err=-42650 keyRequest:0x0` -> `FAILED to create SPC` -> Music `ICError -7101 "Failed to generate server playback context data"`. Music then skips to the next track, and every track repeats it (363 `createMovieID ... -42650` lines in the capture).
- `lskdd` starts and resolves its container; the only SEP error in the window is the unrelated `AppleSEPKeyStore ... sel: 43 ret: e00002e2` (already present on every boot).

Conclusion: the stale `ic-key-*.dat` is **not** the cause; disproven. `-42650` comes from FairPlay's `createMovieID` for the packaged-offline-key (Pastis) path, inside `mediaplaybackd`, before any server round trip, so it fails both for a cached key and for a fresh key request. The fault is inside FairPlay on this hybrid (24B156 `libCoreFP`/`lskdd` against the 22H390 SEP/kernel), not in the key cache. Next: disassemble the `createMovieID` / `ojnLk5bGHv1gfF2B7KE62ErZzpg` failure branch that yields -42650 in 24B156 and trace which lskdd/SEP/kernel call it depends on.
