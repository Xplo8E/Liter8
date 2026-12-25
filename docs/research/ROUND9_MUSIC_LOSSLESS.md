# Round 9: Apple Music stuck on a Lossless track (hybrid iOS 27 userland on 18.7.12 base)

Date: 2026-12-21
Device: iPhone XS Max (`iPhone11,6`, `D331pAP`, T8020), `24B156` userland on the `18.7.12` (`22H390`) base, kernel `Darwin 24.6.0` (`xnu-11417`, `PATCHED_ARM64_T8020`), booted 2026-12-21 06:10.
Access: read-only SSH (`tools/sshdev`) plus a host-side log archive request (`idevicesyslog archive`, read-only) and a read-only mount of the local firmware images. No daemon was booted out or killed, no Apple path was written, no restore/boot/provision command was run.

Read alongside: [Round 8](./ROUND8_MUSIC_LOSSLESS.md), [Round 7](./2026-12-19-hybrid27-round7-apple-music-lossless.md), [Round 6 audio](./2026-12-19-hybrid27-round6-audio.md), [SEP shims](./2026-12-19-hybrid27-sep-shims.md).

## 1. Summary

The Round 8 key-acquisition hypothesis is now **confirmed with a decoded log**, and it is **not** a codec, `AudioConverterService`, `VirtualAudio` or sample-rate problem.

A Music lossless attempt at 2026-12-21 08:25:56 failed with this exact chain:

1. `Music` prewarmed a shared key for `skd://itunes.apple.com/<redacted>/s1/e1` from `EnhancedAudioSharedKeys`.
2. The cached key's `renewalDate` (2026-12-18 14:25:54) was in the past, so `Music` requested a renew.
3. `mediaplaybackd` created the FairPlay cryptor, installed the packaged offline key, then `FigPKDKeyManager` -> `keyManager_createMovieIDInternal: created movieId 0 err=-42650`.
4. `FigCPECryptorPKD` reported `Failed to process FigContentKeyResponse on cryptor ... (error = -42650)` for a "response containing a persistent streaming key".
5. `AVContentKeySession` got `CoreMediaErrorDomain -42650`, and the subsequent renew attempt returned `AVFoundationErrorDomain -11862` ("Cannot renew content key request that was previously cancelled or failed").

`-42650` is therefore the primary error; `-11862` is only the follow-up refusal to renew a request that already failed. Nothing in the chain touches decoding.

Separately, the SEP/keybag failure is real and reproducible on this boot: `AppleSEPKeyStore` selector **43** returns `0xe00002e2` (`kIOReturnNotPermitted`), which surfaces as `SecKeyCreateSignature`/`SecKeyCreateRandomKey` `-25308` with `AKSError = -536870174`. That blocks attestation (`BAA`/Anisette), not the `cbcs` movie-key handshake in step 3, which reached the FairPlay cryptor.

What is proven, what is not: the failure is proven to be in the persistent-key/movie-ID layer of `mediaplaybackd` + `lskdd` + `libCoreLSKD`/`libCoreFP`; the exact inner selector that returns `-42650` is **not** yet proven, because the device has no `otool`/`nm`/lldb and the relevant libraries are stripped and obfuscated.

## 2. Method and data sources

- Device shell: `ls`, `cat`, `plutil`, `launchctl print/procinfo`, `ps`, `ioreg`, `sysctl`, `grep -a`.
- `/usr/bin/log` is absent on the device, so the unified log was read two ways:
  - on-disk `Persist/*.tracev3` text (`cat | tr -c '[:print:]'`), and
  - a host-side `idevicesyslog archive` (read-only service) unpacked locally and decoded with host `log show -A`, which gives process, subsystem, category and timestamps.
- Local firmware mounts (read-only): `24B156` OS DMG and the `22H390` decrypted OS DMG, for `otool`/`nm`/`codesign -d` comparisons of the FairPlay, audio and keybag binaries.
- Redaction: `skd://` asset identifiers, account IDs, certificates, hashes and tokens are replaced with `<redacted>`.

Two capture caveats, because they affect how much the log can tell us:

- The persist data I could decode on the host covers 2026-12-21 04:00 to 07:15 (from the earlier segments) and the live sessions after that. The 08:25:56 lossless attempt is in the archive and decodes fully.
- The `Music` process was `Music[4877]` at that moment (it is `Music[6680]` now); the key-renew failure belongs to that instance.

## 3. Evidence

### 3.1 The lossless attempt and its exact failure chain (08:25:56)

Decoded lines (abridged, identifiers redacted):

```text
Music[4877] [amp.iTunesCloud] <ICMusicContentKeySession ...> [SKD] - Prewarming 1 shared keys: ("skd://itunes.apple.com/<redacted>/s1/e1")
Music[4877] [amp.iTunesCloud] [SKD] - Handling key request <AVContentKeyRequest (skd://..., status:0, persistable:0)>
Music[4877] [amp.iTunesCloud] [SKD] - Requesting persistable content key for <AVContentKeyRequest ...>
Music[4877] [amp.iTunesCloud] [SKD] - Returning cached key for key request <AVPersistableContentKeyRequest (..., status:0, persistable:1)>. renewalDate=Fri Dec 18 21:25:54 2026
Music[4877] [amp.iTunesCloud] [SKD] - Attempting to renew stale persisted key for key request <... status:1, persistable:1>. renewalDate=Fri Dec 18 21:25:54 2026
mediaplaybackd[4284] [coremedia:DRM] ckg_createProtectorForSharedMovieID: created <FigPKDPKDCPEProtector>, key system: The FairPlay key system
mediaplaybackd[4284] [coremedia] <<<< FigPKDKeyManager >>>> PKDKeyManagerCreateForPastis: created key manager err:0
mediaplaybackd[4284] [coremedia] <<<< FigPKDKeyManager >>>> keyManagerEntry_create: created entry err:0
mediaplaybackd[4284] [coremedia] <<<< FigCPECryptorPKD >>>> FigPKDCPECryptorCreate: attached externalMonitor unique:1
mediaplaybackd[4284] [coremedia] <<<< FigPKDKeyManager >>>> keyManager_setPropertyForEntryInternal: use offline key:1
mediaplaybackd[4284] [coremedia] <<<< FigPKDKeyManager >>>> PKDKeyManagerGetKeyRequestStateAndID: keyRequestState:1 keyRequestID:0 err:0
mediaplaybackd[4284] [coremedia] <<<< FigPKDKeyManager >>>> keyManager_setPropertyForEntryInternal: set packaged offline key:0x...
mediaplaybackd[4284] [coremedia] <<<< FigPKDKeyManager >>>> keyManager_createMovieIDInternal: created movieId 0 err=-42650
mediaplaybackd[4284] [coremedia:DRM]  ck_logProcessResponseFailed: Failed to process FigContentKeyResponse on cryptor (error = -42650) {
        Key system in play: The FairPlay key system
        Response type: A response containing a persistent streaming key
        Had an IV attached?: NO
}
mediaplaybackd[4284] [coremedia:DRM]  ckb_transitionRequestToTerminalStateWithBossMutex: Key load FAILED! Error reported: { Error Domain=CoreMediaErrorDomain Code=-42650 }
Music[4877] [coremedia] -[AVContentKeyRequest _setError:]_block_invoke: did fail content key request Error Domain=CoreMediaErrorDomain Code=-42650 "(null)"
Music[4877] [coremedia] -[AVContentKeySession renewExpiringResponseDataForContentKeyRequest:]: renewing with err:Error Domain=AVFoundationErrorDomain Code=-11862 "Cannot renew content key request that was previously cancelled or failed"
```

Key readings:

- The request is a **persistable/offline** key request (`use offline key:1`, `packaged offline key`), that is, the `EnhancedAudioSharedKeys` path, not a fresh online license fetch.
- `PKDKeyManagerCreateForPastis`, `keyManagerEntry_create` and `PKDKeyManagerGetKeyRequestStateAndID` all return `err:0`; the first failure is `keyManager_createMovieIDInternal` with `-42650`.
- The `-11862` line is a consequence, not a cause.

### 3.2 `EnhancedAudioSharedKeys` on disk

`/private/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-<redacted>.dat`, 5140 bytes, mtime 2026-12-17 21:25, is an XML plist with exactly these keys: `adamID` (0), `dsid` (redacted), `failureCount` (0), `identifier` (`skd://...`), `key` (data), `keyServerProtocolType` (1), `renewalDate` (real 819296754.9979 = 2026-12-18 14:25:54 UTC, i.e. 21:25:54 local).

So the shared key was fetched on 2026-12-17, expired 2026-12-18, and was never refreshed. `Music` still used it, then tried to renew it, then failed.

### 3.2a Music quality settings (`com.apple.mobileipod.plist`, mtime 2026-12-21 08:39)

The plist is binary; the readable keys are `EnhancedAudioAvailable` (True), `ShowLosslessAudio` (True), `MusicDownloadResolution` (`'48000'`), `MusicHighBandwidthResolution` (`'48000'`). Both resolutions are now set to the lossless 48 kHz value, so the Round 8 caveat ("repro may not actually be lossless") no longer applies: this attempt was a lossless configuration.

### 3.3 SEP / AKS failure (`selector 43`)

Decoded from the archive on this boot:

```text
kernel[0] (AppleSEPKeyStore) "AppleSEPKeyStore":12674:<pid>: operation failed (sel: 43 ret: e00002e2)
ctkd[6098] [CryptoTokenKit:sepkey] <sepk:p256(d) kid=<redacted>>: (akd<235>) unable to sign digest: error e00002e2(-536870174)
akd[235] [authkit:core] Error getting attestations data - Error Domain=NSOSStatusErrorDomain Code=-25308 UserInfo={NSDebugDescription=<private>, AKSError=-536870174}
akd[235] [authkit:core] Anisette succeeded, but BAA failed. This is not expected. Not blocking for error: ...
featureaccessd[333] [CloudSubscriptionFeatures:daemon.networking] Both AuthKit and legacy BAA signers failed
```

- `0xe00002e2` is `kIOReturnNotPermitted` (`sys_iokit | sub_iokit_common | 0x2e2`), which the SEP key store returns for selector 43. The caller is `ctkd[6098]`, and every failure is an ACL-protected (`ock(true);odel(true);osgn(true);oa(true);okd(true)`) p256 key operation, i.e. the SEP-backed attestation key.
- These are **not** the first `-25308`s on the install; the same failure repeats on every attestation attempt (`featureaccessd`, `akd`, `ctkd`).
- Note on the earlier report: Round 8 wrote `AKS = -536870174` as `0xE0000232`. The signed value is `0xE00002E2` (`-536870174`), and `0xE0000232` would be `-536870350`; the `AppleSEPKeyStore` line above settles which code the SEP actually returns. (The `0xE0000232 -> -25308` mapping in `docs/aks-research/E04-securityd-classkey-provider.md:469` is a `securityd` `ks_crypt` status switch, a different layer from the `sepk` error here.)

### 3.4 Daemons

| Service | State on this boot |
| --- | --- |
| `com.apple.fairplayd.H2` | running, pid 105, `runs = 1`, never exited; holds `com_apple_driver_FairPlayIOKitUserClient` |
| `com.apple.adid` | running, pid 26646, `runs = 2`, last exit `JETSAM_REASON_MEMORY_LONGIDLE_EXIT`; holds a `FairPlayIOKitUserClient` |
| `com.apple.lskdd` | not running now; `runs = 1`, last exit `JETSAM_REASON_MEMORY_LONGIDLE_EXIT`; spawned by IPC at 08:25:56 for the lossless attempt |
| `com.apple.fairplaydeviceidentityd` | not running now; `runs = 1`, last exit `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` |
| `com.apple.absd` | not running, `runs = 0`, never exited |
| `com.apple.audiomxd` | running, pid 147 |

- `absd` is still never started, but nothing in the failure chain above calls it; FPS key handling ran through `fairplayd.H2` + `lskdd`.
- Both `FairPlayIOKitUserClient` holders are on the `24B156` binaries, so the kext-level user client is not the immediate blocker (Round 7 already proved the 40-selector / 21-entry `IOExternalMethod` table is identical between `22H390` and `24B156`).

### 3.5 `audiomxd` crash reports

Only one audio-daemon report exists, `audiomxd-2026-12-20-085501.ips` (previous boot, `SIGABRT` on the `com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue` assertion). On the current boot there is **no** `audiomxd` report in 701 diagnostic reports, and the lossless attempt at 08:25:56 did not kill `audiomxd` (it is still pid 147). The CoreMotion abort is a separate track and is not part of this failure.

### 3.6 Codec / converter / output path is healthy in this same attempt

In the same archive window the AudioConverter and HAL traffic is ordinary AAC/lPCM work (`ACMP4AACBaseDecoder`, 48 kHz float/int converters, OOP converter workgroup sync, `VirtualAudioDevice_LDCM AudioDeviceStart (err 0)`); there is no `ACAppleLossless*` error and no `VirtualAudio` exception. The lossless stream never reached the decoder because its key failed first.

## 4. 22H390 vs 24B156 comparison

All numbers below are from the read-only OS mounts of the two firmware images.

| Component | 22H390 | 24B156 | Note |
| --- | --- | --- | --- |
| `usr/lib/libCoreFP.dylib` | 1,325,456 B | 1,110,976 B | FairPlay core, obfuscated |
| `usr/lib/libCoreLSKD.dylib` | 2,001,728 B | 1,837,920 B | LSKD client library |
| `usr/libexec/lskdd` | 23,330,736 B | 22,095,264 B | daemon |
| `usr/sbin/fairplayd.H2` | 21,349,744 B | 18,196,720 B | daemon |
| `usr/sbin/absd` | 3,362,496 B | 2,784,640 B | never started |
| `usr/libexec/fairplaydeviceidentityd` | 4,854,768 B | 6,608,272 B | |
| `usr/libexec/adid` | 3,249,360 B | 3,001,648 B | |
| `.../AudioConverterService.xpc/AudioConverterService` | 53,728 B | 53,824 B | thin XPC host |
| `.../AudioConverterHardenedService.xpc` | absent | 53,296 B | new in 24B156 |
| `.../AudioConverterHighCapacityService.xpc` | absent | 53,840 B | new in 24B156 |

Structural findings:

- `libCoreFP.dylib` and `libCoreLSKD.dylib` are stripped and obfuscated in both builds (only 2 exports each, opaque names such as `_BBdyFX9JObVXUh8aGhB0aD3`). `22H390` `libCoreFP` contains `CoreLSKD`; `24B156` `libCoreFP` contains `CoreLSKD` **and** `GrappaForATH`.
- `libCoreLSKD` in `24B156` gained XPC imports (`_xpc_connection_activate`, `__xpc_type_dictionary`, `__xpc_type_int64`, `_dispatch_once`, `_dispatch_queue_create`, `_sysctlbyname`, `_time`, `_abort`) and the string `com.apple.lskdd.xpc`; `22H390` only has `com.apple.lskdd`. The `24B156` `lskdd` launchd plist also adds `_LimitLoadFromDeviceTree = device-supports-gf2`, a second `MachServices` entry `com.apple.lskdd.xpc`, and a second XPC activity `com.apple.lskdd.vgkijxyk`; the `22H390` plist has only `com.apple.lskdd` and no gf2 gate.
- `24B156` adds `fpassetmanagerd` (`/private/var/db/fpsd/dvp/fpassetmanager`, verified signature bundles) and its XPC protocol `FPAssetServiceProtocol`; `lskdd` imports it (`com.apple.fpassetmanagerd`) only in `24B156`. On device, `fpassetmanagerd[4278]` served an asset to `lskdd[5954]` with `Signature verification succeeded` right after the failing key request.
- `-42650` does not appear as a literal in `mediaplaybackd`, `libCoreFP`, `libCoreLSKD`, `lskdd` or `fairplayd.H2` in either build (it is computed at runtime), so a static pre-image comparison cannot locate the failing call site yet.
- `keybagd` in `24B156` imports `_IOConnectCallScalarMethod`/`_IOConnectCallStructMethod` and the `*_with_opts` AKS family (`_aks_unlock_device_with_opts`, `_aks_se_recover_with_opts`, `_aks_set_system_with_opts`, ...) where `22H390` uses `_aks_change_secret`, `_aks_change_secret_epilogue`, `_aks_se_get_reset_token_for_memento_secret`. This is the same 22H390-kernel / 24B156-userland AKS drift that `l8hybrid27` already handles for `aks_unlock_bag` (selector 12), and it is consistent with the selector-43 refusal.

What this rules out and what it does not:

- Ruled out as the cause of the lossless hang: `FairPlayIOKit` outer `IOUserClient` ABI (identical, Round 7), ALAC/AAC decode, `AudioConverterService` OOP, `VirtualAudio`/HAL output, sample rate/bit depth (48/96/192k all work for unencrypted HLS ALAC, Round 7), and injection (`h27-spawn.log` shows `AudioConverterService`, `fairplayd.H2`, `adid` with `inj=0`; `lskdd`, `fairplaydeviceidentityd`, `absd` are hard-denied).
- Not yet ruled out: the inner movie-ID/KC handshake inside `libCoreLSKD`/`libCoreFP`/`lskdd` (obfuscated), whether `-42650` originates from a keybag/SEP class failure or from an FPS protocol/version mismatch, and whether the stale `EnhancedAudioSharedKeys` file is simply invalid for this key server.

## 5. Ranked causes (updated)

| Rank | Cause | Evidence | Discriminating test |
| --- | --- | --- | --- |
| 1 | **Stale/invalid persisted shared key** (`ic-key-*.dat`, fetched Dec 17, renewal Dec 18) that `Music` renews through the persistent-key path | 3.2 + 3.1 chain; failure is `createMovieID` after `set packaged offline key` | Delete/move the one `ic-key-*.dat` aside (write to mobile data, needs operator approval) so `Music` fetches a fresh key; if lossless plays, the file was the trigger |
| 2 | **Movie-ID / KC key operation fails in the FairPlay stack** (`lskdd`/`libCoreLSKD`/`libCoreFP`, possibly over AppleKeyStore) | `createMovieID ... err=-42650`; `lskdd` was spawned by this request; `fpassetmanagerd` served an asset | A pass-through-instrumented `lskdd`/`libCoreLSKD` (or lldb over USB on the host) to log the inner selector and return code of the movie-ID call |
| 3 | **SEP/AKS class key unavailable** (`AppleSEPKeyStore` sel 43 -> `e00002e2`, `sepk` `-25308`) | 3.3; `keybagd` AKS import drift in 4 | p256 `SecKeyCreateSignature` probe with a non-ACL key, or check whether the same `e00002e2` appears at the 08:25:56 attempt's keybag calls |
| 4 | **FPS protocol/version drift** (`24B156` `libCoreLSKD` XPC + `fpassetmanagerd` + `GrappaForATH` vs `22H390` kernel/SEP) | 4 | Run the same key request with `24B156` `lskdd` on a fully stock `24B156` device (control) and compare the inner selector sequence |
| 5 | **`audiomxd` CoreMotion abort** | 3.5 | Not this failure; track separately |

Not implicated: ALAC decoder, `AudioConverterService`, `VirtualAudio`, sample rate/bit depth, ElleKit injection into the FairPlay/converter processes, `absd` (never called in this chain), and `FairPlayIOKit` outer ABI.

## 6. Proper architectural fix design

Nothing here justifies a patch yet, and no code was changed. The fix must sit at the layer the capture proves.

1. **Instrument first, without guessing.** The owning layer is `mediaplaybackd`'s `FigPKDKeyManager` -> `lskdd` -> `libCoreLSKD`/`libCoreFP`. Because those libraries are obfuscated and the device has no debugger, the cheapest discriminating capture is a host-side lldb session over USB on `keyManager_createMovieIDInternal`'s return (or a `DYLD_INTERPOSE`-style pass-through shim on the `lskdd` XPC entry that only logs selector and return code). That is a `device/` change with tests, or a host-only debug session; it must be one or the other, not a hunch patch.
2. **If the stale shared key is the trigger:** the correct fix is a guard, not a bypass: on `EnhancedAudioSharedKeys` load, treat an expired `renewalDate` (or `failureCount > 0`) as absent and re-fetch, and document the migration. Owning code is Apple's (`iTunesCloud`/`MediaPlaybackCore`), so this would be a documented device-side workaround (delete the file) rather than a repo patch.
3. **If it is AKS/SEP class drift:** the owning repo layer is the kernel AKS passthrough (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift`) plus `device/hybrid27fix/l8hybrid27.c` and `device/sepctkd/`/`device/keychainprobe/`. A selector-43 shim would follow the existing pattern: intercept only the canonical handle forms already handled, always call stock first, retry only on the exact `kIOReturnNotPermitted`/bad-argument pair, never widen for non-AKS clients, and add negative pass-through tests (`KernelHybridAKSPassthroughResolverTests`, `l8hybrid27` host self-tests). A selector-43 shim is **not** justified by this evidence yet, because no log line ties selector 43 to the 08:25:56 attempt.
4. **If it is FPS protocol drift:** a `device/` compatibility shim would have to be narrow and fail-closed, with the same "stock first, only exact mismatch" rule, and a documented control run on stock `24B156`.

## 7. Verification boundary

- **Verified on device this round:** the exact 08:25:56 failure chain (`-42650` at `createMovieID`, then `-11862`), the `EnhancedAudioSharedKeys` plist contents and its expired `renewalDate`, both Music resolutions at `48000`, daemon states, `absd runs = 0`, `AppleSEPKeyStore` selector 43 -> `e00002e2` -> `-25308`, `fairplayd.H2` and `adid` holding `FairPlayIOKitUserClient`, no `audiomxd` crash on this boot, and `h27-spawn.log` injection decisions.
- **Verified statically (host mounts):** the binary size/structure deltas in section 4, the `lskdd` launchd plist deltas, the `fpassetmanagerd`/`FPAssetServiceProtocol` addition, and the `keybagd` AKS import drift.
- **Unverified:** the inner selector and caller that produce `-42650`, whether the movie-ID failure is SEP/AKS-backed or purely FPS-protocol, and whether a fresh shared key would let lossless play. No live lldb capture was possible in this read-only session, and no Music UI repro was driven by me.
