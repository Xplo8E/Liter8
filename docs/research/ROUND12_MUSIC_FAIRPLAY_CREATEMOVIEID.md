# Round 12: Music lossless `-42650` inside FairPlay `createMovieID` (`ojnLk5bGHv1gfF2B7KE62ErZzpg`)

Date: 2026-12-23
Repo HEAD: `fa64ed6` (research only; no source edits)
Device: iPhone XS Max (`iPhone11,6`, `d331pap`, A12), iOS 27.2.1 (`24B156`) userland on the `22H390` hybrid boot chain, RootHide (`<jbroot>`).
Stats: `[LOG]` host-decoded device log captures (`/tmp/r12logs/ll_show.txt`, `l2.txt`, `/tmp/l9/all.txt`), `[STATIC]` host disassembly/strings against 24B156 and 22H390 files, `[INFER]` inference. Live SSH was **not reachable** at the end of this slice (USB `iproxy` port 22 returned `Connection reset by peer` / `Connection refused`; Wi-Fi `192.168.1.247:22` refused), so no new `[HW]` claims are made.

Read alongside: [ROUND12_MUSIC_LOSSLESS.md](./ROUND12_MUSIC_LOSSLESS.md), [ROUND11_MUSIC_FAIRPLAY_42650.md](./ROUND11_MUSIC_FAIRPLAY_42650.md), [ROUND10_MUSIC_PKD_DISASS.md](./ROUND10_MUSIC_PKD_DISASS.md), [ROUND10_MUSIC_LOSSLESS_FP.md](./ROUND10_MUSIC_LOSSLESS_FP.md).

## Verdict

**Status: BLOCKED on the exact inner check; the failure is narrowed to the `mediaplaybackd` -> `lskdd` (`com.apple.lskdd.xpc`) FairPlay-PKD request, not the `ic-key` cache, not the CRL/`cert_info` asset fetch, and not the outer FairPlayIOKit/IOUserClient ABI.**

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| 1 | The `ojnLk5bGHv1gfF2B7KE62ErZzpg` trace is the **5-argument obfuscated provider helper called from `_keyManager_ensureMovieIDInternal` (`24B156` MediaToolbox)**: `(app-cert bytes, len=2598, CFArray of one 1-byte CFData `0x01`, count=1, out movieID)`. Its failure is the `-42650` returned to `_GetMovieIDGuts` and logged as `created movieId 0 err=-42650`. | High | **root-caused (call identity)** |
| 2 | The `2598`-byte input is Apple's **FairPlay Streaming application certificate bundle** `https://s.mzstatic.com/skdtool_2021_certbundle.bin`, fetched/cached by `iTunesCloud` `ICCertificateCache` and logged in the same capture (`length: 2598`). The bundle contains two DER certificates (`FPS1`, `fps2048.itunes.apple.com`). Refreshing it at 10:55:33.531 did not change the result (next calls at 10:55:33.534+ still return `-42650`). Expiry is not enforced by FPS by Apple's own guidance, so expiry is not the cause. | Medium | **root-caused (input identity; stale-cert cause ruled out)** |
| 3 | The failure returns in **lskdd's request path, before the certificate-info/CRL asset fetch completes**: first call at 10:54:52.582 created the `com.apple.lskdd.xpc` connection at .583, and `ojnLk5` returned `-42650` at .715, while `fpassetmanagerd` did not finish starting (`Serving asset: 20 bytes`) until .790. Later calls return in 2-20 ms with no fpassetmanagerd/container activity. So the 20-byte `cert_info` asset, CRL download, and `MAEIssueDCRTWithCompletion`/MobileActivation CRL path are not the direct cause. | High | **root-caused (timing elimination)** |
| 4 | No `AppleSEPKeyStore` selector failure, AKS selector 104 failure, AMFI `deviceUnlocked`, sandbox denial, or FairPlayIOKit kernel error line is present in the failing windows. `sel: 43 e00002e2` comes only from `ctkd` (pid 248/259) and is unrelated. AKS selector 104 exists in both `22H390` and `24B156` dispatch tables; if a selector-104 call had failed from lskdd it should have produced the same `"AppleSEPKeyStore":12674:<pid>: operation failed (sel: ...)` line the other failed selectors produce. | High | **narrowed (failure not an observed kernel/AKS refusal)** |
| 5 | `FairPlayIOKitUserClient` outer ABI is identical across `22H390` (72.13.0) and `24B156` (72.19.0): same 40 selector mask, same 21 `IOExternalMethod` entries, same 16 active selector input/output structure sizes (`0x20`, `0x260`, `0xc18`, `0xc20/0xc10`, `0x228`, `0x404`, `0x804`, `0x7c/0x10`, `0x7d8`, `0x8c`, `0x30`, `0x40`, `0x48`, `0x10`), same PAC diversifiers and vtable slots. A selector/outer-struct mismatch is therefore not the cause. | High | **root-caused (negative)** |
| 6 | The remaining unproven layer is the **inner** FairPlay/LSKD implementation shared by `lskdd`/`MediaToolbox` and the `24B156` vs `22H390` kernel kexts (`FairPlayIOKit` 72.13 vs 72.19, `AppleSEPKeyStore` selector 104 semantics, or the lskdd `libCoreKE` dlopen calls). All are obfuscated (`ojnLk5` has no symbol; log strings are referenced through encrypted tables), and the exact branch returning `-42650` could not be resolved statically or observed live in this slice. `24B156` FairPlayIOKit adds `StashedContext`/`PersistResumeParams`/LSKD context state not present in `22H390`; candidate inner whitebox drift remains unverified. | High | **narrowed / unverified** |

## 1. Symptom and observed transaction

`[LOG]` `/tmp/r12logs/ll_show.txt` (10:54 capture) and `/tmp/r12logs/l2.txt` (11:20 capture), all `mediaplaybackd` entries:

```text
10:54:52.582 mediaplaybackd[6519] [com.apple.han:default] ojnLk5... called with param0: '30 82 04 CE 30 82 03 B6 A0 03 02 01 02 02 08 01 70 15 8C 71 59 0E 38 ...' param1: 2598, param2: '01', param3: 1
10:54:52.583 mediaplaybackd[6519] [com.apple.xpc:connection] activating connection: ... name=com.apple.lskdd.xpc
10:54:52.584 launchd[1] ... Successfully spawned lskdd[6522] because ipc (mach)
10:54:52.694 containermanagerd_system[130] ... peer[6522] ... container query ...
10:54:52.715 mediaplaybackd[6519] ojnLk5... returned with status: -42650, param4: 0x0
10:54:52.715 mediaplaybackd[6519] <<<< FigPKDKeyManager >>>> keyManager_createMovieIDInternal: 0x789187300 created movieId 0 err=-42650
10:54:52.715 mediaplaybackd[6519] <<<< FigCPECryptorPKD >>>> FigPKDCPECryptorCreateKeyRequest: 0x7872d6a00 keyInfo:[] err=-42650 keyRequest:0x0
```

`fpassetmanagerd[6523]` first logged `Serving asset ...: 20 bytes` at `10:54:52.790`, **75 ms after** `mediaplaybackd` had already received `-42650` and after `fpassetmanagerd` startup (`10:54:52.775`). The same ordering is visible in the 11:20 stream (`l2.txt` lines 205291 `called` -> 205788 lskdd starts -> 205843 fpassetmanagerd connection -> 206582 `returned -42650` -> 207464+ fpassetmanagerd logs). This rules out the 20-byte `cert_info` asset as the immediate failing input for the first request, and rules out CRL/asset download as a prerequisite for the error.

Subsequent tracks/requests return `-42650` every time (31 `returned -42650, param4: 0x0` lines at 10:55:32-10:56, 362 at 11:20, zero non-`-42650` returns), including after a freshly downloaded certificate bundle at `10:55:33.531`.

## 2. Input identity: the 2598-byte blob is the FairPlay app cert bundle

`[LOG]` The Music log shows the same length and URL:

```text
10:55:33.531 Music[4204] [ICCertificateCache ...] Updated cached certificate data for URL: https://s.mzstatic.com/skdtool_2021_certbundle.bin, length: 2598, expiration: Wed Dec 23 13:37:29 2026
11:20:04 Music[7727] [ICCertificateCache ...] Returning cached certificate data for URL: https://s.mzstatic.com/skdtool_2021_certbundle.bin, expiration: Wed Dec 23 13:37:29 2026
```

`[STATIC]` Host fetch of that public URL (read-only) returns exactly 2598 bytes starting `30 82 04 CE 30 82 03 B6 ...`, identical to the log prefix; it parses as two concatenated DER certs:

| Cert | Subject | Issuer | notBefore | notAfter |
| --- | --- | --- | --- | --- |
| 1 (1234 B) | `C=US, O=Apple Inc, CN=FPS1` | `Apple Key Services Certification Authority` | 2012-07-25 | 2014-07-26 |
| 2 (1364 B) | `CN=fps2048.itunes.apple.com` | `Apple FP Service Enable RSA CA - G1` | 2020-04-07 | 2022-04-07 |

Apple's FairPlay Streaming guidance says application-certificate expiry is not enforced at system level, and the same bundle is served from Apple's CDN to normal iOS clients. Refreshing the cached bundle at 10:55:33 did not change the `-42650` result, so a corrupt/stale app-certificate file is not the cause.

`[STATIC]` `MediaToolbox` `_keyManager_ensureMovieIDInternal` (`0x1973ce0e0`) shows the 5-argument call that exactly matches the `ojnLk5` trace: it reads the CFData bytes/length (`x22`), packs the CFArray of CFData elements (`x23`) into a contiguous buffer, and calls the obfuscated dispatcher at `_Qhl17oSYJtCJIxM`/`_V2qUlL4PZ5VKVXDsUHg5z` with `(data, len, buffer, count, &out)`. The trace labels this helper `ojnLk5bGHv1gfF2B7KE62ErZzpg`; the calibration is exact (`param1=2598`, `param2='01'`, `param3=1`, `param4=0`).

## 3. XPC / timing / daemon evidence

- `[LOG]` `mediaplaybackd` opens `com.apple.lskdd.xpc` 1 ms after `ojnLk5` is entered; launchd spawns `lskdd` (pid 6522/7739) on demand.
- `[LOG]` `lskdd` performs its daemon startup concurrently: `xpc_activity_register`, connection to `com.apple.fpassetmanagerd`, `com.apple.mobileassetd` `AppleKeyServicesCRL2` query, then `container_system_group_path_for_identifier` (class 13, systemGroup `systemgroup.com.apple.lskdrl` per entitlements) and `Daemon status changed from 0 to 1`.
- `[LOG]` The first `-42650` reply arrives before `fpassetmanagerd` completes startup and before `lskdd`'s own daemon status change; later calls return in a few milliseconds, with only an `lskdd` analytics message (`com.apple.fairplay.lskd.api_usage` event dropped) observed nearby.
- `[STATIC]` `lskdd`'s ObjC class `CertificateRevocationList` (`0x100001348`..`0x100001d38`) owns the CRL download (`fetchAssetFromBundle:...`, `downloadCertificateRevocationList:::`) and `MAEIssueDCRTWithCompletion` (`0x100002038`, MobileActivation). Those functions implement CRL/asset refresh and are separate from the immediate XPC reply path. `fpassetmanagerd` reads `/private/var/db/fpsd/dvp/fpassetmanager/fps/{,cert_info/}current_bundle.dat` and served the 20-byte asset only at ~.790.
- `[LOG]` No `AppleSEPKeyStore` failure for `lskdd`'s pid; the only kernel AKS lines are `sel: 43 ret: e00002e2` from `ctkd` (pid 248 on 11:20; pid 259/6098 in earlier captures), plus unrelated `sel: 31/49/107/142` in larger archives. `sel: 104` failed lines: 0. AMFI `deviceUnlocked` lines: 0 in the Music windows. Sandbox denials for lskdd: 0.

## 4. Static checks on dependencies (all negative for outer ABI)

- `[STATIC]` `FairPlayIOKit` (22H390 `72.13.0` vs 24B156 `72.19.0`): the IOUserClient selector bitmask and all 21 `IOExternalMethod` entries are identical; the 16 active selectors have identical scalar/structure input counts and sizes and identical PAC/vtable forwarding stubs. No outer selector or struct-size drift exists.
- `[STATIC]` `lskdd` links/dlopens `/usr/lib/libCoreKE.dylib` and resolves `_IWvA5fm4IwMS88oQXDANCS` / `_JY0DfiUyFiVcNw89R4t` (`libCoreKE` exports exactly these two symbols). `libCoreKE` embeds AppleKeyStore_libs (`aks_fairplay_wrap`, `_fairplay_generate_csk_internal`), and both functions call `IOConnectCallMethod` with selector `0x68` (104). `22H390` and `24B156` `AppleSEPKeyStore` both contain selector 104 in their dispatch tables. No failed selector 104 call was logged. Packet capture cannot tell whether lskdd calls these exports on this path; if it does, the 22H390 handler's implementation/expected input was not compared semantically beyond selector presence.
- `[STATIC]` `FairPlayIOKit` 24B156 adds strings `StashedContext`, `PersistResumeParams`, `MAllocated new StashedContext...` vs 22H390 only having `Allocated new StashedContext...`; the "inner whitebox message/version change" boundary noted in Round 7 remains the only identified candidate kernel-kext behavioral drift. No log line proves a FairPlayIOKit error return (the kext's error paths in `ucSendFPMessage` etc. would log to the kernel log, and none appeared).
- `[STATIC]` `lskdd`/`libCoreLSKD`/`MediaToolbox` FairPlay/PKD code is obfuscated: the `-0xa69a` (`-42650`) constants appear in obfuscated dispatcher paths (MediaToolbox 7 `movn wN, #-0xa69a` sites, libCoreLSKD 2, lskdd 7; 22H390 lskdd 21), and the log format strings are referenced through encrypted/indirect data tables (no direct adrp refs). Static mapping of `ojnLk5` to a symbol and of the `-42650` branch to a concrete comparison is not possible without executing/decoding the obfuscated tables.

## 5. Root cause / current best-supported statement

Confirmed:
1. Music hands MediaToolbox the genuine `skdtool_2021_certbundle.bin` (2598 B, two certs) and an array containing one byte `0x01`; MediaToolbox's obfuscated PKD provider helper (`ojnLk5...`, called from `_keyManager_ensureMovieIDInternal`) returns `-42650`.
2. That helper opens an XPC request to `lskdd`; the failure is returned in the XPC request path, in milliseconds on warm calls, and before the `cert_info` asset fetch can complete on cold calls. The `ic-key` cache is disproven as a cause (key-file test), and `cert_info`/CRL/asset refresh is timing-excluded.
3. No userland lock-state, SEP selector-43, AKS selector-104-failure, AMFI, sandbox, or outer FairPlayIOKit ABI/selector failure is observed.
4. The only remaining identified difference between this hybrid and a stock `24B156` stack is the **kernel-side FairPlay kext layer** (FairPlayIOKit 22H390/72.13 and/or AppleSEPKeyStore 22H390) versus the 24B156 FairPlay/LSKD userland; either lskdd returns an error from an inner FairPlay/IOKit operation, or the error is generated in the obfuscated FairPlay provider inside `lskdd`/`libCoreLSKD` after the lskdd request. Which exact check returns `-42650` is **unverified**.

## 6. Proposed fix

**No repo change is justified yet.** Do not add a kernel resolver, DeviceTree tweak, or `lskdd`/FairPlay pass-through based on this evidence: the outer ABI is identical, the cache and asset paths are ruled out, and weakening a FairPlay/SEP check would violate the fail-closed rule.

If the next discriminating capture proves a specific failed call:
- A failing **AKS selector 104** (`AppleSEPKeyStore` ret) would make the owning layer `Sources/Liter8Core/Resolvers/Kernel` (`KernelHybridAKSPassthroughResolver` shape); it must not fabricate a SEP cryptographic result and only a semantic, stock-first, exact-match retry would be admissible.
- A failing **FairPlayIOKit inner method/send message** would be a userland/kernel kext version mismatch; the owning layer is the firmware/resource pairing, not a runtime shunt. Do not patch FairPlayIOKit (DRM kext) or bypass PlayReady/FairPlay checks.
- If lskdd returns `-42650` from its own certificate/state validation before calling IOKit, the fix would belong at the `lskdd`/device provisioning compatibility layer only once the exact check is named; no `device/` edit is proposed now.

## 7. Smallest discriminating on-device test (next)

1. With a working host log capture, run one lossless track and capture **5 s** of `l8oslog --debug` filtered to `lskdd`, `mediaplaybackd`, `AppleSEPKeyStore`, `FairPlayIOKit`, `com.apple.fairplay.fpssdk`, `com.apple.han` (`./tools/sshdev 'l8oslog --debug'` as used for `ll_show.txt`). Confirm the `ojnLk5` -> XPC -> `-42650` timing again and look for any `AppleSEPKeyStore ... sel: 104` / FairPlayIOKit error line. This is non-invasive and already known to show no AKS/FairPlayIOKit logs, so:
2. If that is silent, the decisive test is a **host-attached lldb breakpoint session** on `lskdd` during one request (operator approval required; not executed here): break on `_IWvA5fm4IwMS88oQXDANCS` and `_JY0DfiUyFiVcNw89R4t` (libCoreKE dlopen exports) and on the `IOConnectCallStructMethod` symbol; print arguments/selector/return. If the results show `-42650` returned before libCoreKE or before any IOKit call, the failing check is in the obfuscated lskdd request handler; if libCoreKE/IOKit is reached, record the selector and IOReturn. This is the smallest test that separates "obfuscated userland check" from "hybrid kernel-kext call".
3. Control (only if hardware spare): run the same `24B156` userland with the matching `24B156` kernel kexts, or a `22H390` userland control, to confirm the dependency on the `FairPlayIOKit`/`AppleSEPKeyStore` version pairing.

## 8. Regression risk

- No source or device change was made in this slice; no regression risk from the analysis itself.
- If a future change proposes an AKS selector-104 or FairPlayIOKit compatibility shim, it would affect all FairPlay-protected playback and SEP key operations for every app, not only Music. Any such shim must be fail-closed, stock-first and exact-match; this evidence does not support one.

## 9. Verification boundary

- **Verified [LOG]:** the 10:54 and 11:20 call chain and exact arguments; the 2598-byte certificate length, URL and cache logs; the fresh-cache update and continued `-42650`; the ordering proving the first `-42650` precedes `fpassetmanagerd` serving the 20-byte asset; absence of AKS/AKS-104/AMFI/Sandbox/FairPlayIOKit error lines; the `lskdd` container lookup and CRL/mobileasset activity.
- **Verified [STATIC]:** `_keyManager_ensureMovieIDInternal` 5-argument call matching the trace; `FairPlayIOKit` selector mask/21-entry table equality; `lskdd` entitlement/dlopen surface; `libCoreKE` selector-104 wrappers; `FairPlayIOKit` 24B156 new `StashedContext`/`PersistResumeParams` strings; public cert bundle parse and cert dates.
- **Not verified / blocked:** exact branch inside the obfuscated `ojnLk5`/lskdd provider returning `-42650`; whether lskdd invokes `libCoreKE` or FairPlayIOKit on this request and with which selector/arguments; whether 22H390 `AppleSEPKeyStore` selector 104 accepts the 24B156 input struct and returns matching output; the correspondence between the `24B156` `StashedContext` change and the failing call; any live device re-check (SSH unreachable during this slice).
