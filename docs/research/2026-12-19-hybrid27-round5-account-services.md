# Hybrid iOS 27 on A12 (`24B156` / `22H390`): Round 5 Track 1 — Account, Cloud, Music, and App Store Investigation & AKS Arity Fix

**Date:** 2026-12-19  
**Target:** `iPhone11,6` (`d331pap`, A12 `T8020`) booting iOS 27.2.1 (`24B156`) hybrid userland atop iOS 18.7.12 (`22H390`, `xnu-11417.140.69.706.66~1`) kernel (964-record `boot-hybrid-sep`)  
**Status:** **ISSUES (root causes proven; distinct `AppleSEPKeyStore` arity fix implemented & unit-tested; live user-facing symptoms are primarily blocked on the cross-track `libusrtcp.dylib` ~3.5 ms `ETIMEDOUT (60)` bug owned by Track 5 `discord-net-ws`)**

---

## 1. Executive Summary

| Symptom / Area | Root Cause | Evidence Level | Fix / Owner |
| --- | --- | --- | --- |
| **Settings -> Account / Cloud shows "Cannot connect"; device list does not load** | **`libusrtcp.dylib` fails 100% of direct TCP SYNs with `error: 60` (`ETIMEDOUT`) in 2.38–8.03 ms** (median **3.67–3.81 ms**), well before server `SYN-ACK` arrives. `akd[222]` has failed `FetchURLBag` against TCP-only `https://gsa.apple.com/grandslam/GsService2/lookup/v2` for **1776.95 s** (~29.6 min uptime). `cloudd[169]` (`nsurlsessiond[190]`) fails 100% (`51/51` SYNs) against TCP-only CloudKit MMCS S3 (`us-ore-00001.s3.dualstack.us-west-2.amazonaws.com:443`) with `NSURLErrorDomain/-1001` (`HttpContextError com.apple.mmcs/3`). `appleid.apple.com` and `idmsa.apple.com` are also TCP-only (`Alt-Svc: none`). | **Observed live on device** (`idevicesyslog`, 262,750 lines) + **host DNS SVCB/`Alt-Svc` matrix** | **Cross-track** (`libusrtcp` / Skywalk timer — Track 5 `discord-net-ws`, corroborated with Track 6 #10) |
| **Music shows "Cannot Connect"** | Same `libusrtcp.dylib` ~3.5 ms `ETIMEDOUT (60)` failure. `api.music.apple.com` is TCP-only (`Alt-Svc: none`), and all 26 tested endpoints advertise `HTTPS(no-alpn)` in DNS SVCB (requiring a TCP request before learning `Alt-Svc: h3`). | **Observed via host endpoint matrix + live `WeatherWidget` `bag.itunes.apple.com` TCP-vs-QUIC trace** | **Cross-track** (Track 5 `discord-net-ws`) |
| **App Store loads catalog, but owned apps show "Get" and tapping "Get" spins then reverts** | `bag.itunes.apple.com`, `amp-api-edge.apps.apple.com`, `is1-ssl.mzstatic.com`, `play.itunes.apple.com`, `init.itunes.apple.com`, and `sf-api-token-service.itunes.apple.com` advertise `Alt-Svc: h3=":443"` (so cached `Alt-Svc` succeeds via QUIC/`libquic.dylib` — observed live in `WeatherWidget` at 331 ms while all 16 TCP fallback SYNs died in ~3.6 ms). Meanwhile purchase/entitlement endpoints (`buy.itunes.apple.com`, `p25-buy.itunes.apple.com`, `mzstorekit.itunes.apple.com`, `pd.itunes.apple.com`, `apps.apple.com`) are **strictly TCP-only (`Alt-Svc: none`)** and fail immediately on `libusrtcp`. | **Observed live (`WeatherWidget` `bag.itunes.apple.com` QUIC vs TCP) + host `Alt-Svc` matrix** | **Cross-track** (Track 5 `discord-net-ws`) |
| **Daemon crashes / `securityd` / `trustd` / `amsaccountsd` / `AppleSEPKeyStore` runtime errors** | **Zero** account/cloud/store/security/trust `.ips` crashes exist on the current 964-record boot (`15:00+`). All historical `.ips` crashes (`13:29–14:34`) were Round 4's `os_channel_init_ring` (`Metadata subtype unknown`), already fixed. `securityd[132]` (`l8keychain.dylib`), `trustd[141]` (`l8trustd.dylib`), and `amsaccountsd[104]` run cleanly. **Zero** `AppleSEPKeyStore` errors (`sel: 17`, `sel: 35`, `e00002c2`, `e00002f0`, `unexpected session uid`) appeared in 262,750 live syslog lines. | **Observed live on device** (`idevicesyslog`, `idevicecrashreport -k`, `ps aux`) | No regression found |
| **Distinct `24B156` -> `22H390` `AppleSEPKeyStore` `scalarInputCount` ABI drift (14 selectors beyond `sel 7/17/35`)** | Full switch-table diff (`0..161` in `22H390` vs `0..168` in `24B156`, `idx = selector - 1`) proves **14 selectors** gained optional trailing scalar argument(s) that default to `0` when omitted in `24B156` but fail with `0xe00002c2` (`kIOReturnBadArgument`) on `22H390`. Previously only `sel 12` (`aks_unlock_bag`) was retried in userspace `l8hybrid27.dylib` (missing `kHardDeny` daemons such as `keybagd`/`securityd`), and `sel 2` (`__create_bag`, `7 -> 6`, used by `l8sepbag` / `l8ctkd` fallback) and 12 other selectors had no compatibility handling. | **Observed via `22H390` + `24B156` kernel & `AppleKeyStore` disassembly** | **Fixed in workspace** (`KernelHybridAKSPassthroughResolver.swift`, zero-trailing-scalar clamp only; strictly fail-closed on non-zero flags; non-hybrid `boot-sep` `274` records untouched) |

*(Note: No sensitive emails, altDSIDs, account identifiers, UUID tokens, ECIDs, or AWS query signatures are recorded in this report.)*

---

## 2. Live Device Diagnostics (`iPhone11,6`, 964-record `boot-hybrid-sep`)

### 2.1 Process & Crash State

- Note on SSH: An initial `ps aux` and crash-directory listing succeeded over `r5_ssh.sh` (`Darwin ... xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020 iPhone11,6`), after which `r5_ssh.sh` returned `Permission denied (publickey,password)` (also observed by Track 7 #9). Remaining live diagnostics used USB `idevicecrashreport -k` and `idevicesyslog` cleanly without touching SSH auth or rebooting.
- All key daemons are running on the current boot (`15:00+`): `akd[222]`, `accountsd`, `appleaccountd[428]`, `amsaccountsd[104]`, `amsengagementd[173]`, `appstored[276]`, `itunesstored[305]`, `itunescloudd[252]`, `storekitd[757]`, `cloudd[169]`, `cdpd[1209]`, `com.apple.sbd[1490]`, `ProtectedCloudKeySyncing[1489]`, `adid[279]`, `absd[1224]`, `securityd[132]`, `trustd[141]`, `keybagd[1278]`, `coreauthd[142]`, `ctkd[253]`, `nsurlsessiond[190]`, `Music[1327]`, `AppStore[1318]`.
- `idevicecrashreport -k` summary: **0** crashes for any account/cloud/store/security/trust daemon from `15:00+`. Every historical crash (`akd`, `appstored`, `itunescloudd`, `cloudd`, `amsaccountsd`, `amsengagementd`, `appleaccountd`, `identityservicesd`, `trustd`, `parsecd`, `passd`, `networkserviceproxy`, `icloudmailagent` at `13:29–14:34`) had `os_channel_init_ring` / `Metadata subtype unknown` (fixed in Round 4 by `KernelHybridSkywalkMetadataResolver`). The sole non-Skywalk historical crash was `coreauthd-2026-12-17-111240.ips` (`LACDTORatchetSEPStateParser _statusFromRatchetState:`).

### 2.2 Live `idevicesyslog` Evidence (Two Captures, 262,750 Lines Total)

1. **`libusrtcp.dylib` SYN -> `tcp signal error: 60` (`ETIMEDOUT`) Timing:**
   - Capture 1 (15 s, `145,718` lines): `31/31` SYNs failed (`nsurlsessiond`: 15, `WeatherWidget`: 16); `min = 2.93 ms`, `median = 3.81 ms`, `max = 4.44 ms`.
   - Capture 2 (20 s, `117,032` lines): `38/38` matched SYNs failed (`nsurlsessiond`: 36, `akd`: 2); `min = 2.38 ms`, `median = 3.67 ms`, `max = 8.03 ms`.
   - Across both captures, `tcp_input flags=[S.]` consistently arrived **tens to hundreds of milliseconds later** on an already-`CLOSED` flow.
2. **`akd[222]` (`AuthKit` / GrandSlam URL Bag):**
   - `15:44:59.420298`: `Bag fetch failed! Error: Error Domain=NSURLErrorDomain Code=-1001 UserInfo={_kCFStreamErrorCodeKey=-2103, ...}` (`https://gsa.apple.com/grandslam/GsService2/lookup/v2`).
   - `15:44:59.420789`: `END [4939] 1776.949934s:FetchURLBag` (~29.6 minutes continuous failure).
   - `C43.1.1.1` (`IPv4`): `tcp_output flags=[S]` at `15:44:59.461168` -> `tcp signal error: 60` at `15:44:59.464507` (**3.34 ms**).
   - `C43.2.1.1` (`IPv4`): `tcp_output flags=[S]` at `15:45:14.525601` -> `tcp signal error: 60` at `15:45:14.529319` (**3.72 ms**); real `SYN-ACK` arrived at `15:45:14.797445` (**272 ms** later, `state=CLOSED`).
3. **`cloudd[169]` via `nsurlsessiond[190]` (CloudKit C2/MMCS S3):**
   - `C795.1.1.1..15` (`15/15`), `C805.1.1.1..16` (`16/16`), and `C806.1.1.1..45` (observed 20/20 before capture end) all hit `https://us-ore-00001.s3.dualstack.us-west-2.amazonaws.com:443`, failing in ~3.4–4.4 ms with `tcp signal error: 60` -> `NetworkingError NSURLErrorDomain/-1001` (`_kCFStreamErrorCodeKey=-2104`, `HttpContextError com.apple.mmcs/3`).
4. **`WeatherWidget[901]` (`AppleMediaServices` `bag.itunes.apple.com`) — Live QUIC vs TCP Proof:**
   - `15:42:30.910809`: `Alt-Svc entry found` for `https://bag.itunes.apple.com/bag.xml?...`.
   - `C9.1.1.1` (`libquic.dylib`): `QUIC connection established in 331.303 ms, RTT 54.535 ms` -> HTTP `200` (`Task finished loading`).
   - Meanwhile **all 16** fallback TCP children (`C9.1.2.1..8` and `C12.1.1.1..8`) failed in ~3.6 ms with `tcp signal error: 60` before their `SYN-ACK` arrived.
5. **Working Security / Trust / Account Subsystems Observed Live:**
   - `securityd[132]` (`l8keychain.dylib`): repeatedly unwrapped (`class 11, 40 -> 32 bytes`) and wrapped (`class 11, 32 -> 88 bytes`) cleanly.
   - `trustd[141]` (`l8trustd.dylib`): flipped `ephemeral-storage(com.apple.security) true -> false`, validated leaf chains with CRLite / stapled OCSP (`revoked=0 definitive=1 fetchFailed=0 timedOut=0`). *(Note: unstapled revocation fetches against TCP-only `ocsp.apple.com` / `ocsp2.apple.com` remain vulnerable to the `libusrtcp` bug.)*
   - `amsaccountsd[104]`: returned cached account and cookie properties cleanly to `WeatherWidget[901]`.
   - **Zero** `AppleSEPKeyStore` / `unexpected session uid` / `operation failed (sel:` / `e00002c2` / `e00002f0` messages across all 262,750 lines (confirming the Round 4 96-record `KernelHybridAKSPassthroughResolver` eliminated the `sel 17`/`35` log loop).

### 2.3 Host-Side Endpoint Matrix (`dig HTTPS` + `curl -sI`, Unauthenticated)

Every one of the 26 tested hosts returned `HTTPS(no-alpn)` in DNS SVCB — meaning **no cold-cache HTTP/3 bootstrap without a prior TCP response**:

| Transport Capability | Endpoints |
| --- | --- |
| **TCP-only (`Alt-Svc: none`)** | `gsa.apple.com`, `idmsa.apple.com`, `appleid.apple.com`, `api.music.apple.com`, `buy.itunes.apple.com`, `p25-buy.itunes.apple.com`, `mzstorekit.itunes.apple.com`, `pd.itunes.apple.com`, `apps.apple.com`, `ocsp.apple.com`, `ocsp2.apple.com`, `us-ore-00001.s3.dualstack.us-west-2.amazonaws.com` |
| **HTTP/3-capable (`Alt-Svc: h3=":443"`, works once cached)** | `bag.itunes.apple.com`, `amp-api-edge.apps.apple.com`, `amp-api.apps.apple.com`, `amp-api.music.apple.com`, `play.itunes.apple.com`, `init.itunes.apple.com`, `sf-api-token-service.itunes.apple.com`, `is1-ssl.mzstatic.com`, `setup.icloud.com`, `gateway.icloud.com`, `ckdevice.icloud.com`, `p25-ckdatabase.icloud.com`, `p25-acsegateway.icloud.com`, `music.apple.com` |

*(Cross-track note: Track 5 `discord-net-ws` (#18) pinpointed the exact `libusrtcp.dylib` root cause as a `g_sk_sysctls` field-shift ABI mismatch under unchanged version `3`: `22H390` keeps `win_scale_factor = 3` at `+0x0b8` and `keepinit = 75000` at `+0x0bc`, whereas `24B156` collapsed ECN fields and reads `+0x0b8` as `keepinit`, turning `win_scale_factor = 3` into a **3 ms** TCP connect timeout before `SYN-ACK` arrives. `KernelHybridSkywalkSysctlsResolver` (`190` records, cave `0xe4b398..0xe4b570`) is disjoint from our cave `0xe45d94..0xe46000`. No networking/Skywalk files were edited in this track.)*

---

## 3. Binary Audit: `22H390` vs `24B156` `AppleSEPKeyStore` Switch Table

Disassembly of `com.apple.driver.AppleSEPKeyStore` in `22H390` (`__TEXT_EXEC` `0xfffffff00934be00`, jump table `0xfffffff009362460`, `adr` `0xfffffff00935a46c`, `0..161`) vs `24B156` (`__TEXT_EXEC` `0xfffffff00911b5e0`, jump table `0xfffffff009134378`, `adr` `0xfffffff00912beac`, `0..168`, with `idx = selector - 1` via `subs w27, w24, #1`):

- Selectors `6` (`_aks_load_bag`), `7` (`_aks_get_lock_state`), `10` (`_aks_wrap_key`), `11` (`_aks_unwrap_key`), `17`, `35`, and `139` (`_aks_memento_get_state`) have identical scalar/struct arity between `22H390` and `24B156`.
- **14 shared selectors** gained optional trailing scalar argument(s) in `24B156` `AppleKeyStore.framework` (`0x2433432f8+`). In every single case, `24B156` `AppleSEPKeyStore` disassembly proves the legacy `22H390` `scalarInputCount` defaults the omitted trailing scalar(s) to `0`, whereas `22H390` strictly rejects the extra count with `0xe00002c2` (`kIOReturnBadArgument`):

| Selector | `24B156` `AppleKeyStore` API | `22H390` accepts | `24B156` sends | `24B156` `AppleSEPKeyStore` trailing scalar semantics |
| ---: | --- | ---: | ---: | --- |
| `2` | `__create_bag` | `6` | `7` | `scalarInput[6] != 0` boolean (`0` in `_aks_create_bag`; affects `l8sepbag` / `l8ctkd` fallback) |
| `5` | `__aks_set_system_with_passcode` | `4` | `5` | `scalarInput[4] != 0` boolean |
| `9` | `_aks_unlock_device` / `_with_acm` | `3` | `4` | `scalarInput[3] != 0` boolean (`0` in `_aks_unlock_device`) |
| `12` | `__aks_unlock_bag` | `3` | `5` (or `4`) | `scalarInput[3]` (`flags & 1`), `scalarInput[4]` (`flags`); previously only retried outside `kHardDeny` in `l8hybrid27.dylib` |
| `18` | `__aks_recover_with_escrow_bag` | `3` | `4` | `scalarInput[3] != 0` boolean |
| `42` | `__aks_verify_password` | `4` | `5` | `scalarInput[4] != 0` boolean |
| `57` | `__aks_remote_peer_get_state` | `1` | `2` | `scalarInput[1]` |
| `58` | `__aks_remote_peer_drop` | `1` | `2` | `scalarInput[1]` |
| `70` | `_aks_se_recover` / `_with_acm` | `3` | `4` | `scalarInput[3] != 0` boolean |
| `72` | `__aks_se_get_reset_token_for_memento_secret` | `3` | `4` | `scalarInput[3] != 0` boolean |
| `105` | `__aks_change_secret_epilogue` | `3` | `4` | `scalarInput[3] != 0` boolean |
| `110` | `__aks_backup_enable_volume` | `2` | `3` | `scalarInput[2] != 0` boolean |
| `124` | `__AKSIdentityChangePasscode` | `1` | `2` | `scalarInput[1] != 0` boolean |
| `126` | `__transfer_primary_identity` | `6` | `7` | `scalarInput[6] != 0` boolean |

*(Also noted: `sel 156`, `sel 160`, and `idx=168` are new `24B156`-only selectors with no `22H390` handler.)*

---

## 4. Semantic Compatibility Fix (`KernelHybridAKSPassthroughResolver.swift`)

Because `KernelHybridAKSPassthroughResolver` already owns the single `AKSUserClient::externalMethod+4` hook in `KernelBootHybridSEPResolver` (leaving `KernelAKSSelector7PassthroughResolver` and non-hybrid `boot-sep` `274` records byte-for-byte unchanged), adding the 60-word `scalarClamp` block directly inside it:

- Requires **zero** shared wiring edits (`KernelPlanResolvers.swift`, `Support.swift`, `PatchCommands.swift` untouched).
- Works universally across all processes including `kHardDeny` daemons (`keybagd`, `securityd`) and standalone tools (`l8sepbag`).
- Uses only volatile scratch registers `X8..X11` and `NZCV`; `X0..X7`, `X19..X29`, `SP`, and `X30` stay intact.
- **Strictly fail-closed:** mutates `arguments->scalarInputCount` (`[X2, #0x28]`) **only** when `arguments != NULL`, `scalarInput != NULL`, the selector matches one of the 14 proven entries, `scalarInputCount` equals the exact `24B156` arity, and **every** extra trailing scalar is `0`. Non-zero trailing flags, mismatched counts, and all other selectors pass through unmodified to stock `22H390` `AppleSEPKeyStore` (preserving `0xe00002c2` and all entitlement checks).
- Sizing & placement on `22H390`: `codeWordCount = 125`, `shimWordCount = 155` (`125` code + `30` DER words = `620` bytes), `156` total patch records (`+60` vs prior `96`). Tail-allocated in `com.apple.kernel` `__TEXT_EXEC` (`0xe45840..0xe46000`, 496 words >= `minimumWords = 310`), placing the cave at `0xe45d94..0xe46000` (disjoint from `KernelValeriaResolver` at `0xe45840..0xe45878`).

### Coordinator Integration Note

- **`ReleaseFixtureTests.swift`** will see `+60` records in `KernelBootHybridSEPResolver` (`hybrid-aks-passthrough`: `96 -> 156`).
- **Deploy needed:** Boot kernelcache rebuild + reboot is required to activate the expanded `KernelHybridAKSPassthroughResolver`; SSHRD rootfs deploy is **not** needed for this change.
- **Important:** Account/Cloud, Music, and App Store "Get" symptoms will **not** resolve until Track 5 (`discord-net-ws`) fixes the `libusrtcp.dylib` ~3.5 ms `ETIMEDOUT (60)` failure.

---

## 5. Verification & Unverified Matrix

See the board report for exact test commands and exit codes executed after finalizing edits.

| Item | Evidence Level | Smallest Discriminating Test |
| --- | --- | --- |
| `libusrtcp.dylib` ~3.5 ms `ETIMEDOUT (60)` blocking `akd` (`gsa.apple.com`), `cloudd` (S3 MMCS), and `bag.itunes.apple.com` TCP fallback | **Observed on device** | Re-test after Track 5 fix: verify `akd` completes `FetchURLBag` and `cloudd` S3 returns HTTP status instead of `-1001`. |
| `24B156` `AppleSEPKeyStore` 14-selector zero-trailing-scalar drift | **Observed (binary disassembly)** | `22H390` + `24B156` kernelcache jump tables + `AppleKeyStore` disassembly |
| `KernelHybridAKSPassthroughResolver` encoding, Capstone disassembly, emulated boundary behavior, fail-closed non-zero flag guards, idempotency, and `22H390` disjointness | **Observed (unit tests + exact `22H390` kernelcache)** | `KernelHybridAKSPassthroughResolverTests` + `liter8 resolve/apply` on `22H390` |
| On-device `aks_create_bag` (`sel 2`), `aks_unlock_bag` (`sel 12` in `kHardDeny`), and repeat boot stability under the 155-word shim | **Unverified on hardware** | Boot rebuilt `boot-hybrid-sep` kernelcache; run `l8sepbag` create+save+load+unlock and verify zero `sel: 2/12 ret: e00002c2` errors. |
| Secondary post-TCP behavior of Settings Account/Cloud, Music playback/library, App Store owned-app "Get", and `fairplayd`/`adid`/`absd` DRM licensing | **Unverified on hardware** | Re-test all 3 reported UI flows after Track 5 restores TCP connectivity (and re-check `idevicesyslog` for `appstored`, `itunesstored`, `itunescloudd`, `adid`, `absd`, `fairplayd`). |
