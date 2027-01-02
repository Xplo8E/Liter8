# Round 10: Apple Music Lossless `-42650` and `AppleSEPKeyStore` sel 43 (read-only deep-dive)

Date: 2026-12-21
Repo HEAD: `630ba94`
Device: iPhone XS Max (`iPhone11,6`, `D331pAP`, T8020), `24B156` userland on `22H390` base, kernel `Darwin 24.6.0` (`xnu-11417`, `PATCHED_ARM64_T8020`), booted 2026-12-21 ~21:23 local.
Access: read-only SSH (`tools/sshdev`), read-only log archive (`idevicesyslog archive`, 1.6 GB, decoded host-side with `log show`), read-only OS DMG mounts (`/private/tmp/l9/os22`, `/private/tmp/l9/os24`) and the read-only `24B156` system cryptex DSC.

Read alongside: [ROUND9_MUSIC_LOSSLESS.md](./ROUND9_MUSIC_LOSSLESS.md), [ROUND9_DEEP_AKS_SEL43.md](./ROUND9_DEEP_AKS_SEL43.md).

No Apple path was written. No daemon was booted out or killed. The single `ic-key-*.dat` file was read as metadata only and left untouched (verified by mtime, section 2).

## 1. Answer first

| # | Question | Answer |
| --- | --- | --- |
| 1 | Is `-42650` a stale cached key? | **Partly: the stale key is the trigger, not the error source.** The file is still the Dec-17 fetch, `renewalDate` 2026-12-18 14:25:54 UTC (expired 3.3 days before this boot). But the code takes the renew path first, and `-42650` is returned *inside* the movie-ID creation after the online SPC exchange already failed. |
| 2 | What actually returns `-42650`? | `GetMovieIDGuts` in `MediaToolbox` (`0x1975dc0f8`) receives it back from a FairPlay function pointer it calls (`blraaz x22` at `0x1975dc2b0`). No `-42650` literal exists anywhere in `MediaToolbox`: the value comes from the obfuscated FairPlay implementation, not from a CoreMedia constant. |
| 3 | Does the FairPlay call get that far? | Yes. `fairplayd.H2` is connected and alive, and `lskdd` is running, so the fast fail is not a dead daemon. |
| 4 | Does the SEP sel-43 failure cause it? | **No evidence, and the timing is against it.** Sel 43 fires from `ctkd` (pid 259) on BAA/attestation work, and BAA still *succeeds* at the same moments the Music key fails (section 6). |
| 5 | Did `l8usermanager.dylib` / `l8localauth.dylib` change anything? | `l8usermanager.dylib` is installed but injected into **zero** running processes on this boot, and `l8localauth.dylib` is not present on the device at all, so neither can have changed anything here. Injecting a dylib into `usermanagerd` is also not on the Music key path. |

## 2. `EnhancedAudioSharedKeys` metadata (read-only)

Path: `/private/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-<redacted>.dat` (one file).

| Field | Value |
| --- | --- |
| Size | 5140 bytes |
| Mode / owner | `-rw-r--r--`, `mobile:mobile` |
| mtime | 2026-12-17 21:25 local (unchanged after this session) |
| SHA-256 (16-hex prefix only) | `aed1622a0d41edb7` |
| Format | XML plist (`<?xml version=`) |
| Plist keys | `adamID`, `dsid`, `failureCount`, `identifier`, `key`, `keyServerProtocolType`, `renewalDate` |
| `renewalDate` | `819296754.9979` = **2026-12-18 14:25:54 UTC** (expired) |
| `failureCount` | 0 |
| `keyServerProtocolType` | 1 |
| `adamID` | 0 |
| `key` payload length | ~3346 bytes (length only; contents not read) |
| `dsid` / `identifier` | present; values redacted (identifier is `skd://itunes.apple.com/<redacted>`) |

Reading: the file was written once on Dec 17 and has never been refreshed or rewritten, and its `failureCount` stays 0, so the renew attempt that fails is never recorded back into it.

## 3. Live process state (this boot)

| Service | State |
| --- | --- |
| `com.apple.fairplayd.H2` | active, pid 105, runs 1 |
| `com.apple.adid` | active, pid 311, runs 1 |
| `com.apple.lskdd` | active, pid 4211, runs 1 |
| `com.apple.absd` | started, pid 4099, then long-idle jetsam exit (`runs = 1`) |
| `com.apple.fairplaydeviceidentityd` | pid 504, then long-idle jetsam exit |
| `com.apple.mediaplaybackd` | active, pid 4151 |
| `com.apple.audiomxd` | active, pid 145 |
| `com.apple.ctkd` | active, pid 259 |
| `com.apple.akd` | active, pid 224 |
| `com.apple.featureaccessd` | active, pid 314 |
| `com.apple.fpassetmanagerd` | active, pid 4126 |
| `com.apple.mobile.usermanagerd` | running, pid 113 (note: the real service name has the `mobile.` prefix, so `launchctl print system/com.apple.usermanagerd` reports NOT-LOADED) |
| `coreauthd` | pid 4049 |

Injection on this boot (from `DYLD_INSERT_LIBRARIES` in each process's environment):

- `l8hybrid27.dylib` is in 473 processes and `lhook` in 174.
- `l8hybrid27` is present in `mediaplaybackd` [4151], `coreauthd` [4049], `ctkd` [259] and `akd` [224].
- It is **absent** from `keybagd` [58], `securityd` [131], `usermanagerd` [113], `lskdd` [4211], `fairplayd.H2` [105], `adid` [311] and `absd` [4099].
- `l8usermanager.dylib` and `l8coreauth.dylib` are in **zero** running processes. `/usr/lib/l8localauth.dylib` does not exist on the device; only `/usr/lib/l8usermanager.dylib`, `l8coreauth.dylib`, `l8keychain.dylib`, `l8hybrid27.dylib` and three others are present.

## 4. `-42650` failure chain (live, this boot)

Latest occurrence 2026-12-21 21:48:44 (earlier ones 21:28:00, 21:28:59, 21:35:06; also 2026-12-20 21:26 and 2026-12-21 08:25). All 9 failures in the archive have the identical shape:

```text
mediaplaybackd  ckg_createProtectorForSharedMovieID: created <FigPKDPKDCPEProtector>  (FairPlay key system)
mediaplaybackd  PKDKeyManagerCreateForPastis: ... err:0
mediaplaybackd  keyManagerEntry_create: ... err:0
mediaplayd       FigPKDCPECryptorCreate: attached externalMonitor unique:1
mediaplayd       keyManager_setPropertyForEntryInternal: use offline key:1
mediaplayd       PKDKeyManagerGetKeyRequestStateAndID: keyRequestState:1 keyRequestID:0 err:0
mediaplayd       keyManager_setPropertyForEntryInternal: set packaged offline key:<ptr>
mediaplayd  [com.apple.han:default] ojnLk5bGHv1gfF2B7KE62ErZzpg called with param0: '<cert blob>' param1: <n> param2: '<..>' param3: <..>
mediaplayd  [com.apple.han:default] ojnLk5bGHv1gfF2B7KE62ErZzpg returned with status: -42650, param4: 0x0
mediaplayd       keyManager_createMovieIDInternal: created movieId 0 err=-42650
mediaplayd       FigPKDCPECryptorCreateKeyRequest: keyInfo:[] err=-42650 keyRequest:0x0
mediaplayd  [com.apple.coremedia:DRM] ck_logRequestDataCreationFailed: FAILED to create SPC on cryptor (error = -42650) ... "Key should have been persistable?: YES", "Encryption method: CBCS-mode per-sample AES encryption"
mediaplayd       ck_logProcessResponseFailed: Failed to process FigContentKeyResponse ... error = -42650
```

Two readings matter:

- The failing call is an FPS request-data (SPC creation) step, logged under the `com.apple.han` subsystem by a function whose name is obfuscated (`ojnLk5bGHv1gfF2B7KE62ErZzpg`). `param0` is a DER certificate blob, which is the FairPlay app certificate.
- The `-42650` comes back from the FairPlay code, not from CoreMedia. The `keyManager_createMovieIDInternal` log line only prints the status it received.

## 5. Static analysis (host-side `24B156` system cryptex DSC)

Extracted from `dyld_shared_cache_arm64e` (iOS 27.2, 4759 images): `MediaToolbox`, `CoreMedia`, `MediaPlaybackCore`, plus `libCoreFP.dylib`, `libCoreLSKD.dylib`, `lskdd`, `fairplayd.H2`, `absd`, `adid`, `fairplaydeviceidentityd`, `fpassetmanagerd` from the `24B156` OS mount.

- `-42650` (`0xFFFF5966`) is **not** a literal in `MediaToolbox`: no `movz`/`movk` pair and no `movn` encoding of it exists anywhere in the binary. It is a runtime value from an obfuscated callee.
- `MediaToolbox` contains the `FigPKDKeyManager` strings and 3 `FigPKDKeyManager` symbols, but `0` `FigPKDKeyManager` occurrences in `CoreMedia`, `libCoreFP` or `libCoreLSKD`, so the movie-ID logic is all in `MediaToolbox` and reaches FairPlay through function pointers.
- The call path is `PKDKeyManagerGetMovieID` (`0x1973cdfec`) → `keyManager_ensureMovieIDInternal` (`0x1973ce0e0`) → an obfuscated dispatcher (`_Qhl17oSYJtCJIxM` at `0x1970eab90` / `_V2qUlL4PZ5VKVXDsUHg5z` at `0x19704b8b4`) → `GetMovieIDGuts` (`0x1975dc0f8`) → `blraaz x22` (`0x1975dc2b0`) into the FairPlay function pointer.
- `GetMovieIDGuts` error paths: `-0x2f80` (`0x1975dc0ec`) for the utility-check failure and the `%s signalled err=%d at <>:%d` path (`0x1975dc250`), while the value that reaches `[x19, #0x10]` (the status the caller logs) comes back from `blraaz`. The observed `-42650` therefore originates in the callee, not in a CoreMedia-owned constant.
- `libCoreFP.dylib`, `libCoreLSKD.dylib`, `lskdd` and `fairplayd.H2` are stripped and obfuscated: `libCoreFP` exports 8 opaque names and `lskdd` exports only `__mh_execute_header`. They cannot be traced further statically without a debugger.
- The `han` subsystem string and the `ojnLk5bGHv1gfF2B7KE62ErZzpg` symbol live in **`MediaToolbox`** (1 occurrence each), so the logged function is CoreMedia's FairPlay client glue, which then calls the obfuscated FairPlay provider.

What this rules in and out:

- **In:** the failure is in the FairPlay SPC/movie-ID creation path, below CoreMedia's error handling, reached through a function pointer.
- **Out:** a CoreMedia-side constant, an alternate-selection or decoder problem (in the same window the alternate selection logs show normal `EligibleLosslessAudio` / `PreferredAudioFormat` filtering and the player continues to set up tracks, `FigStreamPlayer fpfs_EstablishTimebase`, `FDurationChanged`, etc.).
- **Not decidable statically:** the exact inner FairPlay selector and why it returns that status.

## 6. SEP `AppleSEPKeyStore` sel 43 `0xe00002e2` on this boot

Verified on the current boot (log archive, 2026-12-21 21:23 to 21:56):

```text
21:40:15, 21:48:41-45, 21:48:53, 21:55:05, 21:56:17  kernel  "AppleSEPKeyStore":12674:259: operation failed (sel: 43 ret: e00002e2)
21:56:17  featureaccessd  SEPClientObject: createKey -> ctkd
21:56:17  ctkd     <sepk:* kid=0000000000000000>: (featureaccessd<314>) unable to generate key: error e00002e2(-536870174) ACL=<SecAccessControlRef: cku;ock(true);odel(true);osgn(true);oa(true);okd(true)>
21:56:17  featureaccessd  SecKeyCreateRandomKey failed: NSOSStatusErrorDomain Code=-25308 "Failed to generate keypair"
21:56:17  featureaccessd  (DeviceIdentity) com.apple.MobileActivation.ErrorDomain Code=-1 "Failed to create reference key."
21:56:17  featureaccessd  Legacy BAA signer failed: Unable to retrieve reference key
21:56:17  akd      authkit/fetch-attestation-data-sync -> BAASigning
21:56:17  akd      (DeviceIdentity) Returning cached certificates: <cert ... i: Basic Attestation User Sub CA1>
```

Conclusions:

- **Sel 43 still fires, and only from `ctkd` [259]** (`:12674:259`, the per-pid prefix in the kernel log identifies the calling process). It is a p256 key generation/signing with ACL `ock/odel/osgn/oa/okd` all true, which is the SEP attestation key. It follows the known `SEPOS -36 -> kIOReturnNotPermitted` mapping documented in [ROUND9_DEEP_AKS_SEL43.md](./ROUND9_DEEP_AKS_SEL43.md) section 3.4.
- **It does not stop BAA from completing.** Seconds later `akd` returns cached `Basic Attestation User Sub CA1` certificates and signs. So the legacy BAA signer fails while the AuthKit signer succeeds, which matches the Round 9 line "Anisette succeeded, but BAA failed. This is not expected. Not blocking".
- **It is not correlated with the Music key failure.** The `-42650` events at 21:28:00, 21:28:59, 21:35:06 and 21:48:44.296/44.380 come after sel-43 bursts at 21:48:41-45, but the same `-42650` also occurs at 21:28:00 with no sel-43 burst nearby, and a sel-43 burst at 21:40:15 has no `-42650`. No log line ties them.
- **Proper architectural conclusion:** leave the SEP refusal alone. It is a SEP-enforced policy refusal on a hybrid with `ephemeral-storage=1` / `no-effaceable-storage=1`, not an ABI mismatch, and weakening it would mean fabricating a SEP answer for a cryptographic operation. The only legitimate owner would be `KernelHybridAKSPassthroughResolver`, and only if a future capture proves a wrong-handle artifact rather than a policy refusal. Nothing in this round proves that.

## 7. Ranked causes (updated)

| Rank | Cause | Evidence | Discriminating test |
| --- | --- | --- | --- |
| 1 | **Stale persisted shared key** (Dec 17 fetch, expired Dec 18) driving a renew that the FairPlay stack cannot complete | Section 2, section 4; all 9 failures come from the offline/packaged-key path | Move the one `ic-key-*.dat` aside (needs operator approval, mobile data) so Music fetches a fresh key. If lossless plays, the file was the trigger |
| 2 | **FairPlay SPC/movie-ID creation fails** inside the obfuscated provider | `ojnLk5b...` returns `-42650`; `GetMovieIDGuts` propagates the callee status | lldb over USB on `GetMovieIDGuts`'s `blraaz` return, or a pass-through shim on the `lskdd` XPC entry that logs selector and return code only |
| 3 | **FPS protocol/version drift** (`24B156` `libCoreLSKD` XPC + `fpassetmanagerd` + `GrappaForATH`) | Round 9 section 4 | Same key request against a stock `24B156` control device |
| 4 | SEP/AKS class key unavailable | Section 6 | Not supported: BAA still succeeds and there is no temporal correlation |
| 5 | `audiomxd` CoreMotion abort | Round 9 section 3.5 | Separate track |

## 8. Proper fix recommendation

Nothing here justifies a repo patch yet, and no code was changed.

1. **First, the operator-side data fix (cheapest discriminating test).** With approval, move `ic-key-*.dat` aside and retry one lossless track. That is an Apple-owned data path, not a repo path.
2. **If it still fails, instrument rather than guess.** The owning layer is `MediaToolbox` `GetMovieIDGuts`/`keyManager_ensureMovieIDInternal` plus the FairPlay provider. A host-side lldb session over USB on the `blraaz` return, or a logging-only pass-through shim on `lskdd`'s XPC entry, would name the inner selector. That is a `device/` change with tests, or a host-only debug session, not both.
3. **If it turns out to be AKS/SEP:** the owner is `Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift` plus `device/hybrid27fix/l8hybrid27.c`, with stock-first, exact-match-only retry rules and negative pass-through tests. Sel 43 is **not** justified by this evidence.

## 9. Verification boundary

- **Verified on device (live):** the `ic-key-*.dat` metadata, the daemon states, the injection set, the sel-43 caller (`ctkd` 259) and its `e00002e2` return, the BAA success after the SEP refusal, and 9 identical `-42650` chains from the decoded archive.
- **Verified statically (host DSC / OS mount):** the absence of a `-42650` literal in `MediaToolbox`, the `FigPKDKeyManager` ownership, the call path to `blraaz`, and the obfuscated nature of the FairPlay libraries.
- **Unverified:** the exact inner FairPlay selector and status meaning behind `-42650`, the reason the SPC exchange is refused, and whether a fresh shared key would let lossless play. No debugger capture was possible in this read-only session.
- **Not attempted:** any DRM bypass, any write to `ic-key-*.dat` or keybag/FairPlay data, any daemon restart, any dump of key material.
