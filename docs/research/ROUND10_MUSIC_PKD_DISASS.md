# Round 10: `keyManager_createMovieIDInternal` err `-42650` host-side disassembly (`24B156`)

Date: 2026-12-21
Scope: host-only static analysis. Zero code edits, zero device actions, zero DRM bypass. Inputs read-only.
Builds on: [ROUND9_MUSIC_LOSSLESS.md](./ROUND9_MUSIC_LOSSLESS.md), [ROUND9_DEEP_AKS_SEL43.md](./ROUND9_DEEP_AKS_SEL43.md), [Round 7](./2026-12-19-hybrid27-round7-apple-music-lossless.md), [ROUND8_MUSIC_LOSSLESS.md](./ROUND8_MUSIC_LOSSLESS.md).

## 1. Answer first

**Status: ISSUES (partially resolved).**

| # | Question | Verified answer |
| --- | --- | --- |
| 1 | Where is `keyManager_createMovieIDInternal`? | It is not a standalone function in `24B156` `MediaToolbox`. It is **inlined** into `_keyManager_ensureMovieIDInternal` (`0x1973ce0e0`), which logs `"<<<< FigPKDKeyManager >>>> %s: %p created movieId %llu err=%d"` using the literal `"keyManager_createMovieIDInternal"` (`__cstring` `0x197ae22c5`). Callers: `_keyManager_createKeyRequestForEntryInternal` (`0x1973cbc18`), `_PKDKeyManagerSetPropertyForKeyID` (`0x1973cd678`), `_PKDKeyManagerGetMovieID` (`0x1973ce06c`). |
| 2 | What produces `-42650` (`0xffff5966`)? | Not a literal anywhere in `MediaToolbox`, `iTunesCloud`, `MediaPlaybackCore`, `CoreMedia`, `libCoreFP`, `libCoreLSKD`, `lskdd`, `fairplayd.H2` or `mediaplaybackd`. It is assembled at runtime as `mov w22, -0xa69a` inside the obfuscated helper **`_Rr2gWoCJX`** (`0x1970eccf8`, sites `0x1970ece74`, `0x1970ee8c0`, `0x197102af4`, `0x197071e3c`, `0x1970c0704`, `0x1970c31f8`, `0x19705f40c`): `mov w22, -0xa69a` then `braa` through an obfuscated pointer. The value is returned to the caller in `w0`/`w21`. |
| 3 | Is it a FairPlay / CoreMedia / AKS error? | It is a **MediaToolbox-internal opaque status** used by the FairPlay-PKD/PWD family, not an AKS or SEP status. The same helper and constant serve `_EnsureDecryptContextGuts`, `_FigPKDCPECryptorInvalidate`, `_keyManagerEntry_finalize`, and the AOCP key-exchange functions (`_pwdKeyExchangeReceiverAOCP_*`, `_pwdKeyExchangeSenderAOCP_*`, `___FigPWDKeyExchangeSenderAOCP_requestCKCFromServerAfterSendingSPC_block_invoke`). No `kFPError*`, `kCM*` or `IOKit` symbol carries it. |
| 4 | Does it come from `AppleSEPKeyStore` / selector 43? | **No evidence.** None of `libCoreFP`, `libCoreLSKD`, `lskdd`, `fairplayd.H2`, `adid` or `absd` imports any `aks_*` symbol or references `AppleSEPKeyStore`. Round 9's selector-43 `e00002e2` is a separate `ctkd`/`akd` attestation path and is not on the movie-ID call chain. |
| 5 | `22H390` vs `24B156` drift? | Real, and it is **userland-side**: `lskdd` `24B156` gains a full XPC server surface (17 new `xpc_*` imports) that `22H390` does not have; `libCoreFP` swaps allocator/string imports (`malloc_type_malloc`/`free`/`strtol` out; `mmap`/`munmap`/`sched_yield`/`strtoull`/`sysconf`/`abort`/`__error` in); `keybagd` moves to the `*_with_opts` AKS API (60 -> 71 `aks_` imports). `fairplayd.H2`, `adid`, `absd` and `fairplaydeviceidentityd` are unchanged in their IOKit/AKS/XPC import surfaces. |

## 2. Method and limits

- 24B156 userland: the mounted OS at `/private/tmp/l9/os24` and the system cryptex DSC (`dyld_shared_cache_arm64e`, iOS 27.2, 4759 images) at `/Volumes/RaveB24B156.D421D431SystemCryptex`. `ipsw dsc extract` pulled `MediaToolbox`, `iTunesCloud`, `MediaPlaybackCore` and `CoreMedia`; `ipsw dsc stubs` (with the `.a2s` cache written to `/tmp`) mapped stub addresses to names.
- 22H390 userland: the mounted OS at `/private/tmp/l9/os22`. Its DSC is **not** on this host (the restore cryptex is absent from the extracted DMG), so framework-level 22H390 comparison was limited to standalone binaries and libraries (`libCoreFP`, `libCoreLSKD`, `lskdd`, `fairplayd.H2`, `adid`, `absd`, `fairplaydeviceidentityd`, `keybagd`, `mediaplaybackd`).
- Disassembly: `r2`, plus a bounded ARM64 decoder over `__text` for call-graph and constant work (`BL`/`B`/`B.cond`/`CBZ`/`TBZ`/`MOVN`/`MOVK`).
- Not done: running any device command; dumping any key material; mounting new images.

## 3. The `-42650` call graph in `24B156` `MediaToolbox`

`_keyManager_ensureMovieIDInternal` (`0x1973ce0e0`) decodes a packaged key blob (`CCKeyDerivation`-style loop), branches on a key-scheme word at `[movieIDRef]` (`cmp w8, 2` / `cmp w8, 3`, else `mov w21, -0x2f7f`), calls the opaque `_Qhl17oSYJtCJIxM` (`0x1970eab90`) or `_V2qUlL4PZ5VKVXDsUHg5z` (`0x19704b8b4`), and stores the result. Its nonzero returns become `w21`, which is what the `created movieId ... err=` log prints.

`_Qhl17oSYJtCJIxM` is a flattened obfuscated dispatcher: it computes a target through table walks over `__AUTH_CONST` pointer tables and tail-branches (`braa`/`blraa`) into a shared body (`_Rr2gWoCJX` and the `oysOw9zb8.` continuation at `0x1970ed4a8`). Inside that body:

```text
1970ece74:  mov w0, -0xa69a          ; 0xffff5966
1970ece78:  mov x17, 0x93fe
1970ece7c:  braa x9, x17
```

and the same constant at `0x1970ee8c0` (continuation function `0x1970ee728`), `0x197102af4` (`X4YQtfVMnk`, `0x197102980`), plus the `0x19705e884`/`0x197065584`/`0x1970c0000` family. The helper's tail (`0x1970ed470..0x1970ed4a4`) writes fields through `[x0]`/`[x0, 8]` and returns, so the error word is carried out in `w0`/`w21` unchanged.

Callers of the `-0xa69a`-bearing helper, and therefore the consumers of this status class:

| Caller | Address | Family |
| --- | --- | --- |
| `_keyManagerEntry_finalize` | `0x1973ceab0` | key manager |
| `_EnsureDecryptContextGuts` | `0x197519c94` | FairPlay decrypt context |
| `_FigPKDCPECryptorInvalidate` | `0x1979a9250` | FairPlay cryptor |
| `_pwdKeyExchangeReceiverAOCP_Finalize` / `_ProcessIncomingMessageAndCreateReply` | `0x197498ac8` / `0x197498c7c` | PWD/AOCP key exchange |
| `_pwdKeyExchangeSenderAOCP_Finalize` | `0x1974a611c` | PWD/AOCP key exchange |
| `___FigPWDKeyExchangeSenderAOCP_requestCKCFromServerAfterSendingSPC_block_invoke` | `0x19795737c` | PWD/AOCP key exchange |

Evidence class: **[S] static, host, exact build 24B156**. The symbolic meaning of `-0xa69a` inside FairPlay is not proven; the number is opaque to the public layer.

## 4. `EnhancedAudioSharedKeys` and the renewal path (`iTunesCloud`, `24B156`)

Symbols and strings found in `iTunesCloud`:

- `+[ICMusicContentKeySession enhancedAudioSharedContentKeyPath]` (`0x1b674c50c`), `+[ICContentKeySession enhancedAudioSharedContentKeyPath]` (`0x1b6753040`), `__cstring` `Media/EnhancedAudioSharedKeys/` (`0x1b68471e6`) and `ic-key` (`0x1b683f4bf`).
- `-[ICFileContentKeyStore saveKey:forIdentifier:adamID:withRenewalDate:accountDSID:keyServerProtocolType:]` (`0x1b66b4284`), `removeKeyForIdentifier:` (`0x1b66b44cc`), `incrementFailureCountForKeyWithIdentifier:` (`0x1b66b4938`), `loadKeyForIdentifier:error:` (`0x1b66b421c`).
- `-[ICMusicContentKeySession _renewExpiredKeys]` (`0x1b6750744`) and `-[ICMusicContentKeySession _performKeyDeliveryRequestForContentKeyRequest:persistResponse:isRenewal:]` (`0x1b674e8dc`).
- Log strings `"[SKD] - Returning cached key for key request %@. renewalDate=%@"` (`0x1b68680da`) and `"[SKD] - Attempting to renew stale persisted key for key request %@. renewalDate=%@"` (`0x1b6868185`), matching the Round 9 device capture exactly.

`_renewExpiredKeys` walks the persisted entry store, and for each expired entry calls into `_performKeyDeliveryRequest...`. No direct `BL` to `removeKeyForIdentifier:` or `saveKey:` exists in `iTunesCloud` `__text`: those are Objective-C dispatch (`objc_msgSend`), so static tracing stops at the message send. What is proven is that the renewal entry point exists and is reachable; what is not proven statically is whether a failed `-42650` response removes the stale entry or only bumps `failureCount` (the store exposes both).

Evidence class: **[S] static, host**, consistent with the **[D] device log** in Round 9.

## 5. `22H390` vs `24B156` import-surface diff

Standalone binaries compared with `nm -u`, filtered to IOKit/AKS/XPC.

| Binary | 22H390 | 24B156 | Delta |
| --- | --- | --- | --- |
| `lskdd` | 5 (`IOConnectCallStructMethod` + 4) | 29 | **+17 `xpc_*`** (`xpc_connection_create_mach_service`, `send_message_with_reply_sync`, `dictionary_get_audit_token`, `dictionary_get_data`, `set_int64`, `xpc_get_type`, `xpc_release`, ...). Matches the `com.apple.lskdd.xpc` Mach service and `FPAssetServiceProtocol` additions already seen in Round 9. |
| `libCoreFP.dylib` | 32 | 36 | `-free`, `-malloc_type_malloc`, `-strtol`; `+__error`, `+abort`, `+mmap`, `+munmap`, `+sched_yield`, `+strtoull`, `+sysconf` |
| `libCoreLSKD.dylib` | 0 AKS/IOConnect | 0 | none |
| `fairplayd.H2` | 24 | 24 | **none** |
| `adid` | 19 | 19 | **none** |
| `absd` | 1 | 1 | **none** |
| `fairplaydeviceidentityd` | 28 | 28 | **none** |
| `keybagd` (AKS) | 60 `aks_` | 71 `aks_` | `*_with_opts` family in, `_aks_change_secret*`/`_aks_verify_password_memento` out (same drift as Round 9 sec. 4) |

The `lskdd` XPC growth is the only structural change on the FairPlay daemon surface, and it is a `24B156`-only protocol: `22H390` `lskdd` cannot speak it, but in this hybrid the `24B156` `lskdd` runs against the `22H390` kernel, which is not the XPC peer. Whether the XPC peer (`fpassetmanagerd`, present only in `24B156`) is the source of the failure is not proven.

Evidence class: **[S] static, host**, both builds.

## 6. Ranked cause assessment

| Rank | Cause | Supporting evidence | Status |
| --- | --- | --- | --- |
| 1 | **Stale persisted shared key + failed renewal** (B) | iTunesCloud has `_renewExpiredKeys` and the exact stale-renewal log strings; Round 9 device log shows the expired `renewalDate` and the `-42650` at `createMovieID` | **Plausible, not proven** |
| 2 | **Opaque FairPlay-PKD status from the packaged-key path** (D-ish until proven) | `-0xa69a` is generated inside the obfuscated PKD/PWD helper shared by movie-ID, decrypt-context and key-exchange paths | **Proven producer, unproven meaning** |
| 3 | `24B156` `lskdd` XPC / `fpassetmanagerd` protocol vs hybrid base (A/C) | `lskdd` +17 `xpc_*`, `com.apple.lskdd.xpc`, `FPAssetServiceProtocol` | **Unproven** |
| 4 | AKS/SEP selector 43 | Round 9: `SEPOS -36` -> `kIOReturnNotPermitted`; no FairPlay daemon imports AKS | **Ruled out for this chain** |
| 5 | `FairPlayIOKitUserClient` outer ABI | Round 7: 40 selectors / 21 entries identical | **Ruled out** |

## 7. Proper fix recommendation

No patch is justified by this evidence, and none was written. The correct next step is a **discriminating capture**, not a code change:

1. **One-minute operator test (data, not code).** Move the single `EnhancedAudioSharedKeys/ic-key-*.dat` aside on the device (needs operator approval) and replay a lossless track. If it plays, rank 1 is confirmed and the proper fix is a documented migration guard on the stale-key file, not a firmware patch. Expected time: minutes if the file is the trigger.
2. **If it still fails**, capture one `idevicesyslog` archive during the attempt and decode it on the host (`log show -A`), filtered on `FigPKDKeyManager|FigCPECryptorPKD|lskdd|fpassetmanagerd|SKD`. That decides between the LSKD XPC path and the opaque PKD status.
3. **Only then** would a `device/` shim or resolver be considered, and only if the capture shows a concrete `22H390`-kernel / `24B156`-userland mismatch with a fail-closed discriminator. Nothing so far meets that bar.

The root cause is **not** an `AppleSEPKeyStore`/SEP invariant (option D) on this evidence: the `-42650` producer is MediaToolbox userland, not the SEP.

## 8. Verification boundary

- **Verified statically:** the inlining of `keyManager_createMovieIDInternal` into `_keyManager_ensureMovieIDInternal`, its callers, the `-0xa69a` producer sites and the helper's consumers, the absence of `0xffff5966` as a literal in all seven inspected binaries, the `iTunesCloud` key-store/renewal symbol set, and the import-surface diffs in section 5.
- **Not verified:** the semantic meaning of `-0xa69a` inside FairPlay; whether the stale key file is deleted or only failure-counted after a failed response; whether `lskdd`'s new XPC surface is involved; and any `MediaToolbox`/`iTunesCloud` `22H390` vs `24B156` code diff (the `22H390` DSC is not on this host).
- No device was touched, no key material was dumped, no DRM path was bypassed.
