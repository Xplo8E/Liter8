# On-Device TSS Signing Feasibility and A12+ APNonce Behavior (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

Research note evaluating whether an iOS device — specifically **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 / `t8020`, chip `0x8020`, board `0x1A`) on iOS 18.7.12 (`22H390`, kernel `xnu-11417.140.69.706.66~1`, iBoot `11881.140.96`)** (with sibling `iPhone11,4` / `d331ap`, board `0x0A`, and validated `iPhone12,1` / `n104ap` iOS 27 contrasted as reference) — can mint its own Apple TSS tickets (`ApImg4Ticket` / `Cryptex1,Ticket`) from running userspace, where APNonce and boot-nonce state live across IOKit, `libMobileGestalt`, `lockdownd`, Cryptex1/LocalPolicy, and how A12+ hardware derives and rotates APNonce after normal boots. Profile state is strictly **`.experimental` / resolver-verified only — no d331 device has completed a restore or boot yet** ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963), [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16)).

Every technical claim cites either a pinned upstream GitHub source (repository, commit SHA, line numbers, and quoted lines) or a file in this repository / vendored submodules. Claims without primary-source evidence or d331 hardware verification are marked **UNVERIFIED**.

---

## 1. On-Device TSS Request Feasibility (`gs.apple.com`) and Stock iBoot Enforcement

### 1.1 Can iOS Userspace Send a `libtatsu`/`fresh_ticket.py` Request Directly?

**Yes, at the HTTP/TLS protocol level (subject to sandbox egress/entitlements to obtain inputs).**

Apple's TSS signing endpoint (`https://gs.apple.com/TSS/controller?action=2`) is reached over standard HTTPS XML plist `POST` with no host-side USB attestation, no TLS client certificate (mTLS), and no FairPlay hardware handshake in the open-source client implementations:

- **Upstream `libimobiledevice/libtatsu`** ([`src/tss.c`](https://github.com/libimobiledevice/libtatsu/blob/5d31f587710e30a1de07f47e6b5e47badef6b450/src/tss.c#L45-L53), [`L120-L143`](https://github.com/libimobiledevice/libtatsu/blob/5d31f587710e30a1de07f47e6b5e47badef6b450/src/tss.c#L120-L143), [`L1718-L1805`](https://github.com/libimobiledevice/libtatsu/blob/5d31f587710e30a1de07f47e6b5e47badef6b450/src/tss.c#L1718-L1805), commit `5d31f587710e30a1de07f47e6b5e47badef6b450`):
  > `#define USER_AGENT_STRING "InetURL/1.0"` (`src/tss.c:45`)  
  > `#define AUTH_VERSION "1104.0.9"` (`src/tss.c:47`)  
  > `#define TSS_CLIENT_VERSION_STRING "libauthinstall-"AUTH_VERSION""` (`src/tss.c:52`)  
  > `plist_dict_set_item(request, "@HostPlatformInfo", ... "mac");` (`src/tss.c:122-128`)  
  > `const char* urls[6] = { "https://gs.apple.com/TSS/controller?action=2", ... };` (`src/tss.c:1730-1731`)  
  > `header = curl_slist_append(header, "Cache-Control: no-cache");`  
  > `header = curl_slist_append(header, "Content-type: text/xml; charset=\"utf-8\"");` (`src/tss.c:1751-1752`)  
  > `curl_easy_setopt(handle, CURLOPT_SSL_VERIFYPEER, ssl_verify ? 1L : 0L);`  
  > `curl_easy_setopt(handle, CURLOPT_SSL_VERIFYHOST, ssl_verify ? 2L : 0L);` (`src/tss.c:1777-1778`)

- **Liter8's host-side implementation** ([`scripts/fresh_ticket.py#L34-L83`](../../scripts/fresh_ticket.py#L34-L83), [`#L429-L504`](../../scripts/fresh_ticket.py#L429-L504) and [`scripts/tss_proxy.py#L23-L24`](../../scripts/tss_proxy.py#L23-L24), documented in [`docs/design/TSS_FRESH_TICKET_SIGNING.md#L162-L235`](../design/TSS_FRESH_TICKET_SIGNING.md#L162-L235)) constructs the exact same XML plist dictionary (`@HostPlatformInfo`, `@VersionInfo`, `@UUID`, `@ApImg4Ticket`, `ApECID`, `ApNonce`, optional `SepNonce`, `ApSecurityMode`, `ApProductionMode`, `ApChipID`, `ApBoardID`, `UniqueBuildID`, `WIRE_IDENTITY_KEYS` with `WIRE_INTEGER_IDENTITY_KEYS`, and `BuildManifest.plist` component `Manifest` entries) and `POST`s it to `https://gs.apple.com/TSS/controller?action=2`:
  > ```python
  > TSS_PATH = "/TSS/controller?action=2"
  > TSS_CLIENT_VERSION = "libauthinstall-1104.0.9"
  > ```
  > (`scripts/fresh_ticket.py:34,42`)

Nothing in the HTTP request or wire schema requires the requester to be macOS or connected over USB. An unsandboxed/jailbroken iOS binary (or Python/Swift tool) with network connectivity, the target `BuildIdentity` metadata from `BuildManifest.plist` (or pre-extracted manifest digests/keys), the device `ApECID`, and the target `ApNonce` (plus optional `SepNonce`) can send the identical HTTPS request directly from iOS userspace using `NSURLSession`/libcurl/Python `urllib`, provided the build (`22H390`) is currently signed by Apple (`docs/runs/IPHONE11_6_22H390_RUNBOOK.md:27-28`, `docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md:82-85`).

**Caveats / `d331` `STATUS=8` history / UNVERIFIED on-device:**
- **Historical `d331` `STATUS=8` refusal & fixes (`docs/design/TSS_FRESH_TICKET_SIGNING.md:288-344`):** On the `d331` device (`22H390`), Apple answered the initial hand-built `fw boot-rd` TSS request with `STATUS=8 MESSAGE=An internal error occurred.`, while `fw restore-cfw` through `idevicerestore` via the same loopback proxy succeeded. `TSS_FRESH_TICKET_SIGNING.md:292-326` traced three wire-format mismatches against `libtatsu` (`src/tss.c` at `5d31f587`): (1) stale `@VersionInfo` (`libauthinstall-1.1.1` vs `libauthinstall-1104.0.9`), (2) wrong SEP nonce key (`ApSepNonce` vs wire key `SepNonce`), and (3) sending 63 parameter-only keys instead of the 13 `WIRE_IDENTITY_KEYS`. Additionally, `22H390`'s `BuildManifest.plist` encodes `ApSecurityDomain` as `"0x01"` (string), whereas `libtatsu` writes `PLIST_UINT`; `scripts/fresh_ticket.py:77-83,458-467` now coerces `WIRE_INTEGER_IDENTITY_KEYS` (`ApSecurityDomain`, `Ap,OSEnvironment`, `NeRDEpoch`) to integer.
- **UNVERIFIED (Apple TSS server behavior & live `STATUS=0` confirmation on `d331`):** Apple's TSS server implementation is proprietary; live `STATUS=0` acceptance of the repaired `fresh_ticket.py` body on `d331pap` (`22H390`) remains **UNVERIFIED on hardware** (`docs/design/TSS_FRESH_TICKET_SIGNING.md#L341-L344`), as do whether `gs.apple.com` enforces extra undocumented checks on iPhone-originated requests or rejects omitting `SepNonce` on A12 `22H390` (`TSS_FRESH_TICKET_SIGNING.md:703`). Note also that `scripts/tss_proxy.py:25-32` handles `STATUS=168` eUICC field injection when `idevicerestore` sends baseband/eUICC-relevant requests (`TSS_FRESH_TICKET_SIGNING.md:132,198`), whereas `boot-rd` / `boot --fresh-ticket` runs with `euicc_retry=False` (`scripts/device_boot.py:449`).
- Obtaining `ApECID` / `ApNonce` on-device from an App Store-sandboxed app is constrained by iOS entitlements/sandbox rules (see §2), whereas a jailbroken/rootless helper can read hardware identifiers.

### 1.2 Why On-Device Ticket Minting Still Cannot Boot Patched Images on Stock iBoot (`11881.140.96`)

Even if a running `iPhone11,6` device mints a valid `ApImg4Ticket` (`IM4M`) directly from `gs.apple.com`, stock BootROM/LLB/iBoot (`11881.140.96`) still refuses to boot Liter8-patched images (`iBSS`, `iBEC`, `DeviceTree`, `Kernelcache`; A12 `22H390` has no TXM) for two coupled cryptographic reasons:

1. **TSS only signs Apple's `BuildManifest.plist` component `Digest`s for an actively signed build.**  
   `_component_entries` (`scripts/fresh_ticket.py:360-395`) and `libtatsu` (`tss_parameters_add_from_manifest` / `tss_request_add_ap_tags`, [`src/tss.c`](https://github.com/libimobiledevice/libtatsu/blob/5d31f587710e30a1de07f47e6b5e47badef6b450/src/tss.c#L323-L330)) submit the stock `Digest` values and `UniqueBuildID` from `BuildManifest.plist`. Apple's TSS server signs those Apple-approved payload hashes into the `IM4M` manifest (`MANP` properties including `BNCH` and per-component `DGST` tags; see `docs/design/TSS_FRESH_TICKET_SIGNING.md:467-504`). Apple will not sign modified payload digests (`UNVERIFIED` as proprietary server code, though required by `IM4M` format and observed TSS refusals).

2. **Stock Image4 trust evaluation rejects both unmatching payload digests and non-matching boot nonces.**  
   In `apple-oss-distributions/xnu` ([`EXTERNAL_HEADERS/image4/trust.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/image4/trust.h#L132-L146), commit `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`), Image4 evaluation enforces signature authority, environment constraints, nonce currency, and payload hash:
   > `[EAUTH]      The manifest was signed by a key which was either not issued by the expected certificate authority, or the manifest violated the signing key's constraints`  
   > `[EACCES]     The manifest constraints were violated by the environment`  
   > `[ESTALE]     The manifest has been invalidated and is no longer valid for the provided environment`  
   > `[ENOEXEC]    The payload measurement does not match the measurement expected in the manifest`

Consequently:
- Patching any instruction in `iBoot 11881.140.96`, `DeviceTree.d331pap`, or the `xnu-11417` kernel alters the payload measurement (`IM4P`), causing `ENOEXEC` under a stock Apple `IM4M`.
- Minting an `ApImg4Ticket` on-device without a BootROM/LLB/iBoot Image4 signature/digest bypass (such as Liter8's DFU-injected `IBSSValidateResolver`, [`Sources/Liter8Core/Resolvers/iBoot/IBSSValidateResolver.swift#L13-L65`](../../Sources/Liter8Core/Resolvers/iBoot/IBSSValidateResolver.swift#L13-L65), which uses the `stackCanary` callback epilogue shape on `iBoot-11881.140.96` to NOP the branch and force `x0 = 0`) can only authenticate **unmodified, currently signed** Apple binaries for the target nonce.
- Furthermore, during normal boot, BootROM loads NOR iBoot/LLB from storage before XNU or userspace runs; without an active iBoot/LLB exploit or MAC-local policy (macOS Apple Silicon `LocalPolicy`, see §3.3), an on-device ticket cannot alter early boot verification or bypass nonce rotation across reboot (§4).

---

## 2. Reading APNonce and Boot-Nonce on a Running iOS System

Exact locations, property names, and privilege boundaries verified from primary sources:

| Interface / Registry Path | Exact Property / Key / Selector | Value Semantics (A12+) | Required Privilege / Gate | Primary Source |
| --- | --- | --- | --- | --- |
| `IODeviceTree:/chosen` | `"boot-nonce"` (`CFDataRef`, 8 bytes) | **Raw 64-bit generator** used by iBoot on the current boot (NOT the 32-byte entangled `ApNonce`) | Readable via `IORegistryEntryCreateCFProperty` from unsandboxed root/CLI (`nsx26`, `research_ios26_nonce_probe`); App Store sandbox policy **UNVERIFIED** | [`hack-different/apple-knowledge` `iPhone12,1.yaml:50`](https://github.com/hack-different/apple-knowledge/blob/d4ae0dd9cc167c485ba8c7a6a255763dd00f6e7c/_data/devices/iPhone12%2C1.yaml#L50), [`NonceSetX` `nsx26/nsx26.c:142-151`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/nsx26/nsx26.c#L142-L151), [`research/ios26_nonce_probe.c:101-106`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/research/ios26_nonce_probe.c#L101-L106) |
| `IODeviceTree:/chosen` | `"crypto-hash-method"` (`"sha2-384"` or `"sha1"`), `"boot-manifest-hash"` | Hash algorithm & active manifest hash | Same IORegistry `/chosen` read path | [`0x7ff/dimentio` `libdimentio.c:724,1240-1246`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1240-L1246), [`NonceSetX` `x8A4/Registry/registry.c:75-100`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/x8A4/Registry/registry.c#L75-L100) |
| `IODeviceTree:/options` (`IODTNVRAM`) | `"com.apple.System.boot-nonce"` (`"0x" + 16 hex` `OSString`), `"nonce-seeds"`, `"krn.c1bt"` (37-byte Cryptex1 slot), GUID `40A0DDD2-77F8-4392-B4A3-1E7304206516` (`"40A0DDD2-...:anid"`) | Next-boot generator / Cryptex1 seed (`nonce-seeds` / `krn.c1bt`) | **`KernelOnly = 1` (`kIONVRAMOperationRead` included)**: userspace IOKit reads/writes fail; requires kernel memory r/w (`kread`/`kwrite`) | [`xnu` `iokit/Kernel/IONVRAM.cpp:189,200,278,334-337,620-648,1152`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L334-L337), [`AppleMobileApNonce.json:217-223`](https://github.com/blacktop/symbolicator/blob/72fb30ae623e1c5bdbbd882accb8a58fa12ff66f/kernel/24.5/kexts/AppleMobileApNonce.json#L217-L227) |
| `AppleARMPE` → `defaults` → `AppleMobileApNonce` | Selectors `0xC8` (`generateNonce`), `0xC9` (`clearNonce`), `retrieveNonce`; DT keys `"allow-ap-nonce-retrieval"`, `"entangle-nonce"` | `generateNonce` generates/stores & returns entangled `ApNonce`; `retrieveNonce` returns `kIOReturnNotPermitted` when `_allowApNonceRetrieval == 0` | Authorized user-client callers only (`"not authorized"` in `externalMethod`) and DT `allow-ap-nonce-retrieval` for `retrieveNonce` | [`robre/ioreg-archive` `ioreg-iPhone12,1-14.3RC1.txt:1138-1140`](https://github.com/robre/ioreg-archive/blob/c86fa6cf82fa8496a18101ba07151c2796c3af7b/ioreg-iPhone12,1-14.3RC1.txt#L1138-L1140), [`AppleMobileApNonce.json:59,133-163,283-360`](https://github.com/blacktop/symbolicator/blob/72fb30ae623e1c5bdbbd882accb8a58fa12ff66f/kernel/24.5/kexts/AppleMobileApNonce.json#L133-L163), [`libdimentio.c:1103-1122`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1103-L1122) |
| `AppleARMPE` → `defaults` → `AppleImage4` | Nonce domain traps (`IMG4_NONCE_DOMAIN_INDEX_CRYPTEX1_BOOT` / `ASSET` / `GENERIC` etc.) | Domain-scoped Image4 nonces (`Cryptex1,NonceDomain`) | `com.apple.private.security.AppleImage4.user-client` + per-domain entitlement (e.g. `com.apple.private.img4.nonce.cryptex1.boot`) | [`xnu` `EXTERNAL_HEADERS/img4/nonce.h:7-11,269-360`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/img4/nonce.h#L7-L11), [`AppleImage4.json:1238-1362,2697`](https://github.com/blacktop/symbolicator/blob/72fb30ae623e1c5bdbbd882accb8a58fa12ff66f/kernel/24.5/kexts/AppleImage4.json#L2697) |
| `IOAESAccelerator` | Special keys `0x8A3` (APNonce), `0x8A4` (Cryptex1) | Hardware-derived AES keys for A12+ nonce entanglement | Kernel object memory only (`+0xD0`/`+0xD8`); requires kernel r/w (`kread`) from userspace | [`NonceSetX` `nsx26/nsx26.c:54-82`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/nsx26/nsx26.c#L54-L82), [`libdimentio.c:1249-1266`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1249-L1266) |
| `libMobileGestalt` (`MGCopyAnswer`) | `"ApNonce"`, `"ApNonceRetrieve"`, `"BootNonce"`, `"SEPNonce"`, `"FirmwareNonce"`, `"BootManifestHash"` | Exposes entangled `ApNonce` / `BootNonce` to entitled system callers | Private MobileGestalt entitlements (exact entitlement string **UNVERIFIED**) | [`PoomSmart/MGKeys` `mapping-gestalt.h:61,403,416,782,813`](https://github.com/PoomSmart/MGKeys/blob/e40bb88086433bb60bd062a249aa70d55abf67b2/mapping-gestalt.h#L403), [`blacktop/ipsw-diffs` `libMobileGestalt.dylib.md:147-148,180,368,515`](https://github.com/blacktop/ipsw-diffs/blob/f2051b9dfd7c5dd8f5112e6a86f5e054bf6db99a/iOS/18_5_22F76__vs_26_0_23A5260n/DYLIBS/libMobileGestalt.dylib.md#L147-L148), [`doronz88/pymobiledevice3` `diagnostics.py:44-45,93,298,557`](https://github.com/doronz88/pymobiledevice3/blob/f2146caddff0556099deed3bd59d0ed26d3ba1b0/pymobiledevice3/services/diagnostics.py#L44-L45) |
| `lockdownd` (`lockdownd_get_value`) | `"ApNonce"`, `"BootNonce"`, `"ApParameters"`/`"SepNonce"`, `"SEPNonce"` | Normal-mode query for host tools (`ideviceinfo`, `idevicerestore`, `blobsaver`) | Paired lockdown session (`usbmuxd` / network pairing) | `vendor/idevicerestore/src/normal.c:338-358`, [`airsquared/blobsaver` `LibimobiledeviceUtil.java:56-62,163`](https://github.com/airsquared/blobsaver/blob/7630a3eeef5f808d79fb471325c8bd414c13f490/src/main/java/airsquared/blobsaver/app/LibimobiledeviceUtil.java#L56-L62), [`libimobiledevice` `src/lockdown.c:403`](https://github.com/libimobiledevice/libimobiledevice/blob/844a88b8acaf531c6b80f8163b7a2f7ebb76b200/src/lockdown.c#L403) |
| `mobile_image_mounter` | `"QueryNonce"`, `"RollPersonalizationNonce"`, `"RollCryptexNonce"` | Personalized DDI / Cryptex1 nonce query and invalidation | Paired lockdown / RemoteXPC developer service | [`libimobiledevice` `src/mobile_image_mounter.c:421-595`](https://github.com/libimobiledevice/libimobiledevice/blob/844a88b8acaf531c6b80f8163b7a2f7ebb76b200/src/mobile_image_mounter.c#L421-L595), [`blacktop/ipsw` `idev_img_nonce.go:107-117`](https://github.com/blacktop/ipsw/blob/f9c7cd0873cd5f7647832c6137b5dd887ac50a25/cmd/ipsw/cmd/idev/idev_img_nonce.go#L107-L117) |

### Key Verbatim Evidence on NVRAM vs. DeviceTree Permissions

1. **XNU enforces `KernelOnly` on NVRAM reads as well as writes:**
   In `apple-oss-distributions/xnu` [`iokit/Kernel/IONVRAM.cpp:334-337,643-648,1152`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L643-L648):
   > `{"com.apple.System.boot-nonce", .p.Bits.KernelOnly = 1},` (`:334`)  
   > `{"nonce-seeds", .p.Bits.KernelOnly = 1},` (`:337`)  
   > `kernel = current_task() == kernel_task;`  
   > `if (perm.Bits.KernelOnly || kernelOnlyVar(varName)) {`  
   > `    DEBUG_INFO_IF(log, "KernelOnly access for %s, kernel=%d\n", varName, kernel);`  
   > `    ok = kernel;`  
   > `    goto exit;`  
   > `}` (`:643-648`)  
   `kernelOnlyVar` also matches any variable starting with `"krn."` (`KERNEL_ONLY_VAR_NAME_PREFIX`, `IONVRAM.cpp:200,620-624`), covering `krn.c1bt`. Thus, `IODeviceTree:/options` (`IODTNVRAM`) hides `com.apple.System.boot-nonce`, `nonce-seeds`, and `krn.c1bt` from unpatched userspace (`nsx26.c:133-159,232-241` must walk the kernel NVRAM dictionary via `libjailbreak` `kread`).

2. **`AppleImage4` threat model documents why raw seeds stay in kernel / KTRR:**
   In `apple-oss-distributions/xnu` [`EXTERNAL_HEADERS/img4/nonce.h:25-41`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/img4/nonce.h#L25-L41):
   > `1. A nonce seed is stored in an nvram variable which is only writable by the kernel`  
   > `2. When making a new signing request, the nonce seed is encrypted by a UID1-derived key in-kernel and then hashed -- the output of this operation the nonce to be used in the signing request`  
   > `3. On boot, AppleImage4 obtains the nonce seed from nvram and stores it in a data structure which will be covered by KTRR`  
   > ...  
   > `In this system, the raw nonce seed never leaves the kernel, and the nonce itself is a non-reversible representation of the seed.`

3. **`IODeviceTree:/chosen` holds the current-boot raw generator (when populated by iBoot), not the entangled hash:**
   `ichitaso/NonceSetX` [`nsx26/nsx26.c:142-151`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/nsx26/nsx26.c#L142-L151) and [`research/ios26_nonce_probe.c:101-106`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/research/ios26_nonce_probe.c#L101-L106) show that an unsandboxed uid-0 process (`NSXRunner.m:88-90`) can read `boot-nonce` (8 bytes) directly from `IODeviceTree:/chosen` via standard IOKit `IORegistryEntryCreateCFProperty`, without kernel r/w for that property read, and then uses kernel r/w to read key `0x8A3` from `IOAESAccelerator` to entangle it into the 32-byte `ApNonce`.

4. **`AppleMobileApNonce` DT flags (`iPhone12,1` / A13 reference vs. `iPhone11,6` / A12):**
   In [`hack-different/apple-knowledge` `iPhone12,1.yaml:3977`](https://github.com/hack-different/apple-knowledge/blob/d4ae0dd9cc167c485ba8c7a6a255763dd00f6e7c/_data/devices/iPhone12%2C1.yaml#L3977), the `iPhone12,1` (A13) reference DeviceTree contains `entangle-nonce: ''` while `allow-ap-nonce-retrieval` is absent (whereas [`AppleMobileApNonce.json:342-352`](https://github.com/blacktop/symbolicator/blob/72fb30ae623e1c5bdbbd882accb8a58fa12ff66f/kernel/24.5/kexts/AppleMobileApNonce.json#L342-L352) shows `retrieveNonce` assigning `kIOReturnNotPermitted` depending on `_allowApNonceRetrieval`, and `generateNonce` selector `0xC8` remaining the entry point used when callers lack `retrieveNonce` access or need to create a nonce). While A12 (`t8020`) is the first `arm64e` generation using `0x8A3` UID entanglement (`dimentio`, `x8A4`), live `ioreg` values on `iPhone11,6` (`d331pap`, `22H390`) have not been dumped from a booted device yet and remain **UNVERIFIED**.

---

## 3. Preboot Cryptexes, `com.apple.boot.PrivateJSON`, LocalPolicy, and Image4 Personalization on A12+

### 3.1 Preboot Cryptexes and `Cryptex1` Image4 Personalization

Primary sources confirm that Preboot-hosted Cryptex1 payloads (`App`, `System`/`OS`, `MobileAssetBrain`) use **separate** Image4 coprocessor environments and nonce domains from the AP boot ticket (`ApImg4Ticket`):

- **Virtual Cryptex1 coprocessor & trust evaluation:**  
  `xnu` [`EXTERNAL_HEADERS/image4/coprocessor/cryptex1.h:43-78`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/image4/coprocessor/cryptex1.h#L43-L78) defines `IMAGE4_COPROCESSOR_CRYPTEX1` (*"The Cryptex1 coprocessor executing payloads signed by the Secure Boot Extra Content CA"*) with handles `CRYPTEX1_BOOT`, `CRYPTEX1_BOOT_LIVE`, `CRYPTEX1_ASSET_BRAIN`, and `CRYPTEX1_GENERIC`, paired with chip descriptors `IMG4_CHIP_CRYPTEX1_BOOT` / `BOOT_REDUCED` / `BOOT_PROPOSAL` ([`EXTERNAL_HEADERS/img4/chip_cryptex1.h:16-87`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/img4/chip_cryptex1.h#L16-L87)). XNU's `authenticate_root_with_img4` reads `apticket.der` beside the root image and evaluates it with `img4_firmware_evaluate` ([`bsd/kern/imageboot.c:810-885`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/imageboot.c#L810-L885)).
- **Distinct TSS request & ticket:**  
  `libtatsu` ([`src/tss.c:295-312,1662-1690`](https://github.com/libimobiledevice/libtatsu/blob/5d31f587710e30a1de07f47e6b5e47badef6b450/src/tss.c#L1662-L1690)) sends `@Cryptex1,Ticket = true` plus `Cryptex1,*` keys (`ChipID`, `Type`, `SubType`, `ProductClass`, `NonceDomain`, `SystemOS`/`SystemVolume`/`SystemTrustCache`, `AppOS`/`AppVolume`/`AppTrustCache`, `MobileAssetBrain*`); `idevicerestore` handles `Cryptex1` and `Cryptex1LocalPolicy` updaters separately via `restore_get_cryptex1_firmware_data` (`vendor/idevicerestore/src/restore.c:3584-3677,3825-3830`).
- **Separate A12+ Cryptex1 nonce seed & UID entanglement key (`0x8A4`):**  
  `xnu` [`EXTERNAL_HEADERS/img4/nonce.h:289-360`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/img4/nonce.h#L289-L360) enumerates separate `Cryptex1,NonceDomain` domains (`0` snuf-stub, `1` boot `com.apple.private.img4.nonce.cryptex1.boot`, `2` asset brain, `3` generic supplemental). On A12+, `NonceSetX` ([`nsx26/nsx26.c:232-253`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/nsx26/nsx26.c#L232-L253) and [`research/ios26_nonce_probe.c:66-87,108-113`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/research/ios26_nonce_probe.c#L66-L87)) shows the Cryptex1 boot nonce is derived from a 16-byte seed at offset `+5` inside the `KernelOnly` NVRAM variable `krn.c1bt`, encrypted with `IOAESAccelerator` key **`0x8A4`** (not `0x8A3`) and truncated SHA2-384. `libdimentio.c:709-735` similarly resolves active Preboot subdirectories via `IODeviceTree:/chosen` `"boot-manifest-hash"` under `/private/preboot/`.

### 3.2 `com.apple.boot.PrivateJSON`

- **UNVERIFIED (no primary-source evidence found):** Queries across `apple-oss-distributions/xnu`, `libimobiledevice/libtatsu`, `vendor/idevicerestore`, `AsahiLinux/docs`, `blacktop/ipsw`, `blacktop/ipsw-diffs`, `blacktop/symbolicator`, `EthanArbuckle/iPhone17-1_18.2_22C152_Restore`, and web search returned **zero** matches for `com.apple.boot.PrivateJSON` or `PrivateJSON` in Apple firmware/OS components. Neither its existence nor any JSON structure on Preboot can be stated from primary sources. (Known Preboot/boot naming in primary sources uses APFS `/<volume-uuid>/boot/<nsih>`, `iSCPreboot` `LocalPolicy/*.img4`, `com.apple.System.boot-nonce`, and legacy `com.apple.Boot.plist`.)

### 3.3 LocalPolicy (`Ap,LocalPolicy` / `lpol`) and Image4 Personalization Boundaries

- **macOS Apple Silicon `LocalPolicy` (`AsahiLinux/docs`):**  
  On Apple Silicon Macs, LLB fetches a proposed or blessed policy hash from SEP and loads `/<volume-group-uuid>/LocalPolicy/<policy-hash>.img4` (`lpol`) from `iSCPreboot` ([`AsahiLinux/docs` `docs/fw/boot.md:20-56`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/fw/boot.md#L20-L56)). That `LocalPolicy` contains `nsih` (`Ap,NextStageIM4MHash`), `lpnh`/`ronh` (nonce hashes), `coih` (custom kernelcache `fuOS`), and security-mode booleans (`smb0`, `smb1` Permissive Security, `sip1` SSV disable, `sip2` CTRR disable, `sip3` `boot-args` filtering disable). Modifying a container's Boot Policy to Permissive Security requires booting into physical 1TR (cold power-button hold) and Machine Owner authentication against SEP ([`AsahiLinux/docs` `docs/platform/security.md:68-120`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/platform/security.md#L68-L120), [`docs/fw/boot.md:88`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/fw/boot.md#L88)).
- **DFU / Restore `LocalPolicy` in `idevicerestore` & `libtatsu`:**  
  `idevicerestore` injects `Ap,LocalPolicy` (`lpol`) in DFU **only under `if (client->macos_variant)`** (`vendor/idevicerestore/src/dfu.c:131-145,538-547`), and handles restore-time `RecoveryOSLocalPolicy`, `RestoreLocalPolicy`, and `Cryptex1LocalPolicy` in `vendor/idevicerestore/src/restore.c:3825-3830,4541-4593,4910-4915,5243-5287` and `vendor/idevicerestore/src/idevicerestore.c:2635-2806`. `xnu` [`EXTERNAL_HEADERS/image4/coprocessor/ap_local.h:43-69`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/image4/coprocessor/ap_local.h#L43-L69) defines `IMAGE4_COPROCESSOR_AP_LOCAL` (*"The Application Processor executing payloads signed by the Basic Attestation Authority"*), and `libtatsu` [`src/tss.c:145-188,1666-1670`](https://github.com/libimobiledevice/libtatsu/blob/5d31f587710e30a1de07f47e6b5e47badef6b450/src/tss.c#L1666-L1670) requests `Ap,LocalPolicy` + `Ap,NextStageCryptex1IM4MHash` from TSS when `Ap,LocalPolicy` is present.
- **Implication for iPhone / iOS A12+ (`iPhone11,6` / `d331pap` / `22H390`):** iOS/iPhone devices lack macOS 1TR / `bputil` Permissive Security enrollment (**UNVERIFIED** whether any iOS 18.7.12 iPhone update path uses `Cryptex1LocalPolicy` internally), and `Ap,LocalPolicy` tickets must still be signed either by SEP (gated on macOS 1TR physical presence + Machine Owner credentials) or by Apple TSS. Thus Preboot cryptexes / `LocalPolicy` do not offer an on-device TSS bypass to boot patched iOS kernels on `iPhone11,6`.

---

## 4. A12+ APNonce Behavior After Normal (Non-DFU) Boot

### 4.1 UID-Key Nonce Entanglement (`0x8A3`)

Before A12 (non-entangled SoCs), `ApNonce` was an unkeyed digest of the 64-bit generator (`SHA-1(generator)` or `SHA2-384(generator)` truncated to 32 bytes for Image4; see `0x7ff/dimentio` [`libdimentio.c:1242-1248`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1242-L1248), `tihmstar/img4tool` [`img4tool.cpp:1239-1251`](https://github.com/tihmstar/img4tool/blob/126199b4e25d93949649f4d9a82c8526b2fa372e/img4tool/img4tool.cpp#L1239-L1251)).

On A12+ (`arm64e`, DeviceTree `entangle-nonce`), the generator is encrypted with a per-chip UID-derived AES-128 key (`IOAESAccelerator` special key **`0x8A3`**) before hashing:

- **Kernel implementation strings (`AppleMobileApNonce::_generateNonceHash`):**  
  `blacktop/symbolicator` [`kernel/24.5/kexts/AppleMobileApNonce.json:509-539`](https://github.com/blacktop/symbolicator/blob/72fb30ae623e1c5bdbbd882accb8a58fa12ff66f/kernel/24.5/kexts/AppleMobileApNonce.json#L509-L539):
  > `"%s%s:\n%s    raw nonce: 0x%016llx  plaintext 0x%016llx%016llx\n"`  
  > `"%s%s:\n%s    %s: nonce entanglement failed: %08x (%s)\n\n"`  
  > `"%s%s:\n%s    raw nonce: 0x%016llx  ciphertext 0x%016llx%016llx\n"`
- **Exact computation verified in `dimentio`, `x8A4`, and `NonceSetX`:**  
  [`libdimentio.c:1232,1260-1263,1278`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1260-L1263), [`nsx26/nsx26.c:71-82,218-230`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/nsx26/nsx26.c#L71-L82), [`research/ios26_nonce_probe.c:54-64,103-107`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/research/ios26_nonce_probe.c#L54-L64):
  > `// sha384(AES128-CBC(key id, 16 bytes))[:32]`  
  > `CCCrypt(kCCEncrypt, kCCAlgorithmAES128, 0, k.key, 16, k.iv, in, 16, enc, 16, &olen);`  
  > `CC_SHA384(enc, 16, h);`  
  > `memcpy(out32, h, 32);`  
  where the 16-byte plaintext is `{ 0, (uint64_t)generator }`.
- Consequently, on A12+ devices, an external host (and any process without key `0x8A3`) cannot compute `ApNonce` from a generator string alone, and TSS `ApImg4Ticket` manifests store the 32-byte entangled `ApNonce` directly in `BNCH` (`1Conan/tsschecker` [`tsschecker.c:1005-1006`](https://github.com/1Conan/tsschecker/blob/4d9a7875bb6c175e841fc0c16b6d0bcd040324f0/tsschecker/tsschecker.c#L1005-L1006); `docs/design/TSS_FRESH_TICKET_SIGNING.md:524-527`).

### 4.2 Nonce Generation, Freezing, and Rotation Across Normal Boot and Recovery Entry

1. **Normal boot without a stored generator:**  
   When `com.apple.System.boot-nonce` is absent from NVRAM (or no persistent slot is promoted), iBoot chooses a fresh random 64-bit boot generator on every boot:
   > `// No generator stored yet (iBoot picks a random one every boot): let the kernel create the entry`  
   > ([`NonceSetX` `nsx26/nsx26.c:286`](https://github.com/ichitaso/NonceSetX/blob/3351c2365bab93b4d86718c2dfdfe1b562183626/nsx26/nsx26.c#L286))
2. **Freezing a nonce in normal mode (and clearing/rotation):**  
   To hold a consistent `ApNonce` across a reboot into recovery on an unjailbroken A12+ device without knowing/writing a custom generator via `kwrite`, tooling (`airsquared/blobsaver`) queries `ApNonce` in **normal mode** over `lockdownd` *before* entering recovery:
   > `If device doesn't have generator set, need to read the apnonce in normal mode to freeze it.`  
   > [`airsquared/blobsaver` `LibimobiledeviceUtil.java:82,101-126`](https://github.com/airsquared/blobsaver/blob/7630a3eeef5f808d79fb471325c8bd414c13f490/src/main/java/airsquared/blobsaver/app/LibimobiledeviceUtil.java#L82)
   Kernel driver symbols explain why: `AppleMobileApNonce::generateNonce` (`0xC8`) generates a generator, computes its hash via `0x8A3`, and saves it to NVRAM (`_saveNonceInfoInNVRAM` → `40A0DDD2-...:com.apple.System.boot-nonce`, or SEP slot promotion on `_sandcatSupported` devices; [`AppleMobileApNonce.json:223,283-331,463-493,668,825`](https://github.com/blacktop/symbolicator/blob/72fb30ae623e1c5bdbbd882accb8a58fa12ff66f/kernel/24.5/kexts/AppleMobileApNonce.json#L283-L331)). Conversely, `AppleMobileApNonce::clearNonce` (`0xC9`) clears the stored NVRAM entry (`AppleMobileApNonce.json:704-722,884`, `libdimentio.c:1114`), and `AppleImage4` invalidates nonces via a kernel-only NVRAM flag checked on subsequent boot (`xnu` [`EXTERNAL_HEADERS/img4/nonce.h:35-38`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/EXTERNAL_HEADERS/img4/nonce.h#L35-L38)).
3. **Does reboot-to-recovery present a predictable nonce without a generator set in NVRAM?**  
   **No.** Without an already-persisted generator in `com.apple.System.boot-nonce` (either written via kernel exploit/`kwrite` or previously frozen in normal mode via `AppleMobileApNonce::generateNonce` / `lockdownd` `"ApNonce"`), iBoot selects a new random generator on boot (`nsx26.c:286`) and rotates the recovery `NONC` across recovery resets (`LibimobiledeviceUtil.java:111-125` explicitly resets recovery and checks whether `ApNonce` changed to detect an unfrozen nonce; `vendor/idevicerestore/src/dfu.c:503-529` and `scripts/device_boot.py:581-594` likewise re-check and re-request TSS if `iBEC` rotates `NONC` on stage handoff).

---

## Relevance to Liter8 (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

Profile `iphone11,6-d331pap-22H390` is **`.experimental` / resolver-verified only ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L940`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L940)) — no `d331` device has completed provisioning or normal boot yet ([`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10))**.

1. **Explains why `fw boot --fresh-ticket` / `fw boot-rd` is required on `d331pap` (`22H390`) and must be host-side at boot time:**
   [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L183-L184`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L183-L184) recorded on `iPhone11,6` hardware that pre-signing SSHRD with a captured `apticket.im4m` (`BNCH` `e11fa717...`) fails because the device regenerates a fresh `NONC` on each boot (`46d2dbd8...`). [`scripts/fresh_ticket.py`](../../scripts/fresh_ticket.py) and [`scripts/device_boot.py#L567-L595`](../../scripts/device_boot.py#L567-L595) implement the viable architecture for a currently signed build like `22H390`: wait until patched `iBSS` (and `iBEC`) have entered recovery with `IBSSValidateResolver` (`Sources/Liter8Core/Resolvers/iBoot/IBSSValidateResolver.swift#L13-L65`) disabling Image4 validation, query live `NONC` via `irecovery -q`, mint an `ApImg4Ticket` matching that live `NONC` (re-minting if `iBEC` rotates `NONC`), verify `BNCH == ApNonce` (`_assert_nonce` / `IMG4Signing`), and send `bootx`.
2. **`d331` `STATUS=8` TSS history and `22H390` `BuildManifest.plist` wire fixes:**
   Initial `fw boot-rd` testing on `d331` hit `STATUS=8 MESSAGE=An internal error occurred.` from Apple TSS while `fw restore-cfw` succeeded (`docs/design/TSS_FRESH_TICKET_SIGNING.md:288-344`), resolved in source by aligning `@VersionInfo` (`libauthinstall-1104.0.9`), wire key `SepNonce`, the 13 `WIRE_IDENTITY_KEYS`, and `WIRE_INTEGER_IDENTITY_KEYS` (`scripts/fresh_ticket.py:77-83,458-467`, converting `22H390`'s `"0x01"` `ApSecurityDomain` string to `PLIST_UINT`). Hardware `STATUS=0` confirmation of this repaired request on `d331pap` remains **UNVERIFIED** (`TSS_FRESH_TICKET_SIGNING.md:341-344`), and the entire restore/fresh-ticket workflow depends on Apple keeping `22H390` signed (`IPHONE11_6_22H390_RUNBOOK.md:27-28`, `IPHONE11_4_IOS18_PORT_DESIGN.md:82-85`).
3. **Shows why on-device TSS minting cannot untether `iPhone11,6` (`22H390`):**
   Even though an iOS userspace tool can speak HTTPS TSS to `gs.apple.com` cleanly (`§1.1`), (a) Apple TSS will never sign Liter8-patched component digests (`kernelcache.release.iphone11`, `DeviceTree.d331pap`, `iBoot 11881.140.96`; note `22H390` has no TXM), (b) stock BootROM/LLB/iBoot reject altered digests with Image4 `ENOEXEC` (`§1.2`), (c) A12 `t8020` devices without a persisted/frozen NVRAM generator boot to an unpredictable `0x8A3`-entangled `ApNonce` (`§4.2`), and (d) iPhone iOS lacks macOS 1TR/SEP Permissive Security `LocalPolicy` (`§3.3`).
4. **Contextualizes open questions in `docs/design/TSS_FRESH_TICKET_SIGNING.md:700-711` for A12 `22H390`:**
   Upstream A12+ primary sources confirm why `BNCH` equals the `0x8A3`-entangled 32-byte `ApNonce` directly (`§4.1`, addressing question 3 in `TSS_FRESH_TICKET_SIGNING.md:705-706`), while reinforcing why `scripts/fresh_ticket.py:47-48` and `device_boot.py` keep `NONC` length dynamic (`hexlen / 2`, question 1) and why `SepNonce` omission (`:703`) and host-set `setenv boot-args` delivery on `d331` `iBEC` (`:710-711`, `IPHONE11_4_IOS18_PORT_DESIGN.md:185`) remain **UNVERIFIED** on `d331` hardware. On-device TSS querying is useful only for jailbroken blob-saving (`0x8A3`/`0x8A4` via `kread`, `NonceSetX`/`dimentio`), not untethered custom-firmware boot.

---

## Gaps

The following items lack direct primary-source verification or `d331` hardware execution in this research pass and remain **UNVERIFIED**:

1. **`com.apple.boot.PrivateJSON`:** Zero references found across `xnu`, `libtatsu`, `idevicerestore`, `AsahiLinux/docs`, `blacktop/ipsw`, `blacktop/ipsw-diffs`, `blacktop/symbolicator`, or `EthanArbuckle/iPhone17-1_18.2_22C152_Restore`. Existence and semantics are unverified.
2. **A12 / T8020 (`iPhone11,6`, `d331pap`, `22H390`) hardware & SEP nonce-slot behavior:** `AppleMobileApNonce.json:151,217,319-446,771-783` shows a `_sandcatSupported` path using SEP nonce slots (`sidp-rom-manifest-hash`, `_getBootedSlotAndState`, `_pickNewNonceSlot`) alongside NVRAM `com.apple.System.boot-nonce` and `anid`. Which SoC generations take `_sandcatSupported` (A12 vs. A13/A14+), how `KernelSEPResolver`-patched boots on `xnu-11417` affect `AppleMobileApNonce` (`_readNonce: failed because SEP is not up`), and `DeviceTree.d331pap` `entangle-nonce` / `allow-ap-nonce-retrieval` runtime behavior remain **UNVERIFIED** without a live `d331` boot.
3. **Unprivileged / App Store sandbox readability of `/chosen` `"boot-nonce"` and `MobileGestalt` entitlements on iOS 18.7.12 (`22H390`):** `NonceSetX` reads `/chosen` from an unsandboxed uid-0 helper (`NSXRunner.m:88-90`). Exact Seatbelt/entitlement gates for `IODeviceTree:/chosen` `"boot-nonce"`, `MGCopyAnswer("ApNonce")` / `"ApNonceRetrieve"`, and `lockdownd` `"ApNonce"` nonce-freezing on `22H390` are unverified without `22H390` sandbox profile / entitlement inspection or device testing.
4. **iPhone iOS 18.7.12 (`22H390`) use of `Cryptex1LocalPolicy` / `Ap,LocalPolicy` during restore/Splat updates:** `idevicerestore` (`restore.c:3825-3830,4910-4915`) and `libtatsu` (`tss.c:1666-1670`) implement `Cryptex1LocalPolicy`, `RecoveryOSLocalPolicy`, and `RestoreLocalPolicy`, whereas `dfu.c:538-540` gates `Ap,LocalPolicy` on `macos_variant`. Exact triggers on `iPhone11,6` `22H390` are unverified.
5. **Live Apple TSS acceptance (`STATUS=0`) of repaired `fresh_ticket.py` requests & A12 `SepNonce` omission:** Proprietary server validation (`gs.apple.com`) for the `STATUS=8`-fixed `fresh_ticket.py` body on `d331pap` (`TSS_FRESH_TICKET_SIGNING.md:341-344`), `SepNonce` omission on A12 (`:703`), and on-device iPhone TSS requests remain **UNVERIFIED** without live network observation on `d331` hardware.
6. **Broader `d331pap` (`22H390`) boot unknowns gating live TSS/normal-boot testing:** No `d331` device has completed a normal boot yet (`IPHONE11_6_22H390_RUNBOOK.md:10,85-145`); SEP shim (`kernel-sep`), Valeria `tbz #0` predicate, `preservesIM4PCompression` / `RestoreKernelCache` restore-cfw behavior, launchd `--reclaim-metadata` shape, Summit OLED display path, and missing `kernel-codesign-invalid` relaxation in `boot-jit` all remain **UNVERIFIED** on hardware.
