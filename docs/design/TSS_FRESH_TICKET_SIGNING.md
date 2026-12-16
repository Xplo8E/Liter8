# Fresh-ticket signing for `fw boot-rd`

Implementation reference for minting an `ApImg4Ticket` at boot time for the
APNonce the device presents in iBEC recovery. Every claim below cites a source
you can re-read: vendored file and line, an installed header, or a URL.

Status of this document: **research**. It does not claim any device behaviour
was observed. Sections marked **UNVERIFIED** have no evidence in this repo and
must be confirmed on hardware before they are relied on.

Companion state at the time of writing (worktree `t3/63379a27`, base `57c21cb`):

- The Swift half is **already committed** (`c8e48b4`, `db0ad4b`): context schema
  3, `bootArguments`, `tss`, and `liter8 img4 assert-nonce`. See
  `Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift:10-22`, `:25-45`,
  `:56`, `:68-74`, `Sources/Liter8Core/Firmware/IMG4Signing.swift:58-233`,
  `Sources/Liter8CLI/ContainerCommands.swift:176-206`.
- The Python half is **not** implemented. `scripts/liter8_workflow.py:115` still
  requires `schema == 2`, and `scripts/boot_artifacts.py` still signs every
  artifact up front from `LITER8_AP_TICKET`.

---

## 1. The flow to build, in order

In `scripts/device_boot.py`, mode `restore`, after stage 3 (iBEC is running) and
before any upload:

1. Read the APNonce from the device: `irecovery -q`, take the `NONC:` line.
2. Build a TSS request for that nonce (section 3).
3. `POST` it to Apple through the managed loopback proxy (section 4).
4. Decode the response and take `ApImg4Ticket`.
5. For each component to upload: `liter8 img4 create <im4p> <ticket.im4m> <img4>`
   (optionally `--fourcc`), then `liter8 img4 assert-nonce <img4> <nonce-hex>`.
6. Upload, `setenv boot-args <context.bootArguments.restore>`, `bootx`.

Any failure at 1-5 must stop before step 6. Nothing stale may be uploaded.

---

## 2. Where the APNonce comes from

`irecovery -q` prints one `NONC:` line. That value is exactly the byte string a
TSS request must carry as `ApNonce`.

**How libirecovery obtains it.** It reads USB **string descriptor index 1** from
the iBoot recovery interface and parses a `NONC:<hex>` tag out of it:

- `src/libirecovery.c:752` — `irecv_get_string_descriptor_ascii(client, 1, buf, sizeof(buf)-1)`
- `src/libirecovery.c:674-736` — `irecv_copy_nonce_with_tag_from_buffer`, the tag parser
- `src/libirecovery.c:697` — `nlen /= 2`, so the nonce byte length is the hex
  string length divided by two
- `src/libirecovery.c:721` — digits parsed with `sscanf(..., "%02X", ...)`
- `src/libirecovery.c:3306-3307` — called for `NONC` (ApNonce) and `SNON`
  (SepNonce) on connect
- Source: <https://github.com/libimobiledevice/libirecovery/blob/master/src/libirecovery.c>

**Length.** Do not hardcode it. `nlen = hexlen / 2`
(`libirecovery.c:697`) means the device decides. For cross-checking only:
`scripts/apticket.py:126-129` matches a 32-byte nonce out of an
idevicerestore debug log for the validated n104 target, so 32 bytes is the
expected value on this class of device. A12 (T8020/d331) is **UNVERIFIED** in
this repo; carry whatever length the device reports and let `assert-nonce`
compare it.

**`irecovery -q` output format** — `tools/irecovery.c:166-195`:

```
NONC: <contiguous lowercase hex, no separators>
SNON: <contiguous lowercase hex, no separators>
```

- `print_hex` uses `printf("%02x", ...)` (`tools/irecovery.c:162`) — lowercase,
  contiguous, no spaces, no `0x`.
- A device that reports nothing prints the literal `NONC: N/A`
  (`tools/irecovery.c:186`). Treat `N/A`, empty, odd-length and non-hex as
  **failure**, never as "no nonce needed".
- The surrounding lines include `SRNM:` (serial) and `ECID:`
  (`tools/irecovery.c:176-178`). Do not log the full `-q` output; capture only
  the `NONC:` line, and never echo the nonce itself in an error path.

The hex printed here is the same value TSS signs, byte for byte: idevicerestore
feeds `client->nonce` straight into `ApNonce` with no transform
(`src/idevicerestore.c:2422-2424`), and it obtained that value from the same
`NONC` descriptor (`src/idevicerestore.c:2168-2177`,
`src/recovery/recovery.c` `recovery_get_ap_nonce`).

`ApNonce` goes into the request as a **plist `<data>`**, not a string: the bytes
are `bytes.fromhex(hex)` of the `NONC` value.

---

## 3. The TSS request

### 3.1 What the request actually looks like

There is **no** `ApIm4P` key and no per-component ticket sub-structure. One
request produces one `@ApImg4Ticket` boolean and one top-level entry per
manifest component:

```
{
  "@HostPlatformInfo": "mac",
  "@VersionInfo": "libauthinstall-1104.0.9",   # src/tss.c:47,52,130 @ 5d31f58
  "@UUID": "<random 36-char GUID>",
  "@ApImg4Ticket": true,

  "ApECID": <uint>,            # device ECID
  "ApNonce": <data>,           # from NONC
  "SepNonce": <data>,          # from SNON, optional; wire key is SepNonce
                               # (src/tss.c:375), ApSepNonce is the parameter name
  "ApSecurityMode": true,
  "ApProductionMode": true,
  # NOT sent: ApSupportsImg4 is a client-side parameter, never a wire key

  "UniqueBuildID": <data>,
  "ApChipID": <uint>, "ApBoardID": <uint>, "ApSecurityDomain": <uint>,
  "Ap,OSEnvironment": <uint>,
  "Ap,OSLongVersion": <string>, "Ap,OSReleaseType": <string>,
  "Ap,ProductMarketingVersion": <string>, "Ap,ProductType": <string>,
  "Ap,SDKPlatform": <string>, "Ap,Target": <string>, "Ap,TargetType": <string>,
  "Ap,Timestamp": <string>,

  # Conditional, written from the parameter side (src/tss.c:376-393):
  "NeRDEpoch": <uint>, "PearlCertificationRootPub": <data>,
  "AllowNeRDBoot": <bool>,     # all three only when the identity has them
  "PermitNeRDPivot": <empty data>,  # only when NeRDEpoch is set (src/tss.c:379)
  "UID_MODE": <bool>,          # from UID_MODE, else false when
  "Ap,SikaFuse": <uint>,       # Info.RequiresUIDMode is true (src/tss.c:381-393)

  # NOT sent: BMU,*, Bb*, SE,ChipID, Savage,*, Yonkers,*, Rap,*, Baobab,*,
  # eUICC,ChipID, Timer,*, Cryptex1,*, USBPortController1,*. Those are
  # parameters only (src/tss.c:190-334) for baseband, vinyl, cryptex and
  # local-policy builders this path never calls.

  # <- one entry per BuildManifest component, added here
  "iBEC":             {"Digest": <data>, "EPRO": true, "ESEC": true, ...},
  "RestoreKernelCache": {...},
  "RestoreDeviceTree":  {...},
  "RestoreRamDisk":     {...},
  "RestoreSEP":         {...},
  ...
}
```

Sources:

- `@HostPlatformInfo` / `@VersionInfo` / `@UUID`: libtatsu `src/tss.c:118-141`
  (<https://github.com/libimobiledevice/libtatsu/blob/master/src/tss.c>).
- `@ApImg4Ticket` is a single top-level boolean: `src/tss.c:358`.
- Top-level scalars: `tss_request_add_common_tags` (`src/tss.c:435-449`) and
  `tss_request_add_ap_img4_tags` (`src/tss.c:336-397`).
- Per-component entries: `tss_request_add_ap_tags` (`src/tss.c:710-827`).
- The caller that assembles them for a restore:
  `vendor/idevicerestore/src/idevicerestore.c:2349-2537` (`get_tss_response`);
  scalars at `:2415-2447`, `tss_request_new` at `:2447`,
  `tss_parameters_add_from_manifest` at `:2444`, `add_common_tags` at `:2455`,
  `add_ap_tags` at `:2463`, `add_ap_img4_tags` at `:2472`,
  `tss_request_send` at `:2522`.

### 3.2 Which values come from where

**From the device (read now, per boot):**

| Key | Source |
| --- | --- |
| `ApNonce` | `NONC` from `irecovery -q`. Required — `tss_request_add_ap_img4_tags` errors without it (`src/tss.c:351-354`). |
| `SepNonce` | `SNON` from `irecovery -q` (parameter name `ApSepNonce`). Optional, see section 5. |
| `ApECID` | The device ECID. idevicerestore: `plist_dict_set_item(parameters, "ApECID", plist_new_uint(client->ecid))` (`src/idevicerestore.c:2421`). |

**Constants** (identical for every request):

| Key | Value | Source |
| --- | --- | --- |
| `@ApImg4Ticket` | `true` | `src/tss.c:358` |
| `ApProductionMode` | `true` | `src/idevicerestore.c:2434` |
| `ApSecurityMode` | `true` (`image4supported`) | `src/idevicerestore.c:2436` |
| `ApSupportsImg4` | **parameter only, never sent** — read by libtatsu as the IMG4 include-switch (`src/tss.c:484`, `:766`); `src/idevicerestore.c:2437` sets it on its parameter dict; `tss_request_add_common_tags`/`tss_request_add_ap_img4_tags` never copy it into the request | `src/tss.c:435-449`, `:336-397` |
| `@HostPlatformInfo` | `"mac"` on macOS | `src/tss.c:120-126` |
| `@VersionInfo` | `"libauthinstall-1104.0.9"` — `TSS_CLIENT_VERSION_STRING`; `AUTH_VERSION` is a hardcoded `#define`, not the `configure.ac` release | `src/tss.c:47` (define), `:52` (concatenation), `:130` (written) |
| `@UUID` | fresh random GUID per request | `src/tss.c:99-116`, `:132-136` |

**From the selected BuildManifest build identity** — these keys are siblings of
`Info`, **not** inside it (the brief's phrasing "every `Info` key under `Ap,...`
names" is wrong; `tss_parameters_add_from_manifest` copies them from the
identity's top level, `src/tss.c:190-334`):

- **Required, hard error if missing** (`src/tss.c:194-219`): `UniqueBuildID`,
  `ApChipID`, `ApBoardID`.
- Copied into the request if present — the 13 keys of sections 3.1 and 3.6:
  `Ap,OSEnvironment`, `Ap,OSLongVersion`, `Ap,OSReleaseType`,
  `Ap,ProductMarketingVersion`, `Ap,ProductType`, `Ap,SDKPlatform`, `Ap,Target`,
  `Ap,TargetType`, `Ap,Timestamp` (`src/tss.c:343-351`), `ApSecurityDomain`
  (`src/tss.c:441`), and `NeRDEpoch`, `PearlCertificationRootPub`,
  `AllowNeRDBoot` (`src/tss.c:376-378`).
- Copied into the **parameter** dict only: `BMU,BoardID`, `BMU,ChipID`, every
  `Bb*` hash, `SE,ChipID`, `Savage,*`, `Yonkers,*`, `Rap,*`, `Baobab,*`,
  `eUICC,ChipID`, every `Timer,*`, every `Cryptex1,*`, every
  `USBPortController1,*`. `tss_parameters_add_from_manifest`
  (`src/tss.c:190-334`) copies them for baseband, vinyl, cryptex and
  local-policy builders that `get_tss_response` never calls, so
  `scripts/fresh_ticket.py` must not send them.
- From `Info`: only `RequiresUIDMode` (`src/tss.c:322-325`).

`ApChipID`, `ApBoardID`, `ApSecurityDomain` and `UniqueBuildID` must come from
the **same identity** as the component `Manifest`, or Apple signs a manifest for
a different device. Contrast the context: `tss.chipID`/`tss.boardID`
(`Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift:25-31`) pin the
device, but the Digests can only come from the identity.

**`Manifest` itself.** `tss_parameters_add_from_manifest(..., include_manifest:
true)` copies the identity's whole `Manifest` dictionary into the parameters
under the key `Manifest` (`src/tss.c:326-334`). It is not filtered before
`tss_request_add_ap_tags` sees it.

### 3.3 How one `Manifest` node becomes one request entry

`tss_request_add_ap_tags` (`src/tss.c:710-827`), in order:

1. Skip the key entirely if it is `BasebandFirmware`, `SE,UpdatePayload`,
   `BaseSystem`, `Diags`, or `Ap,ExclaveOS` (`src/tss.c:727-751`).
2. Skip if the entry has no `Info` dictionary (`src/tss.c:753-756`).
3. Skip if `ApSupportsImg4` and the entry has neither `Info.RestoreRequestRules`
   nor `Trusted: true` (`src/tss.c:758-765`).
4. Skip if `Info.IsFTAB` is true (`src/tss.c:785-789`).
5. `entry = copy(manifest_entry)`, then **delete `Info`**
   (`src/tss.c:791-795`). The request entry never contains `Info`.
6. If `Info.RestoreRequestRules` exists, apply it
   (`tss_entry_apply_restore_request_rules`, `src/tss.c:451-526`): each rule has
   `Conditions` matched against `parameters` (`ApRawProductionMode`,
   `ApCurrentProductionMode`, `ApRawSecurityMode`, `ApRequiresImage4`,
   `ApDemotionPolicyOverride`, `ApInRomDFU`) and `Actions` that set booleans on
   the entry. **Otherwise, and only when `ApSupportsImg4`**, set
   `EPRO = ApProductionMode` and `ESEC = ApSecurityMode` (`src/tss.c:805-808`).
7. If the entry is `Trusted` and has no `Digest`, set `Digest` to empty data
   (`src/tss.c:810-814`).
8. Skip if the resulting dictionary is empty (`src/tss.c:816-819`).
9. `request[key] = entry` — **top level, keyed by the manifest component name**
   (`src/tss.c:821-823`).

So a `RestoreKernelCache` node becomes
`{"RestoreKernelCache": {"Digest": <data>, "EPRO": true, "ESEC": true, ...}}`
with the `Info` sub-dictionary removed. `Digest` is the `Manifest` entry's own
`Digest` byte string, copied verbatim — do not recompute it, and do not hash the
file.

### 3.4 Components: what to omit

Nothing. Build the entry set **from the identity's `Manifest`**, exactly as
above, and it is automatically correct per board:

- d331 has no SPTM and no PMP (`Sources/Liter8Core/Firmware/IPSWManifest.swift:920-935`,
  `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`), so those
  keys are simply not in its `Manifest` and never appear in the request.
- A12 has no `Ap,RestoreTrustedExecutionMonitor`/`Ap,SecurePageTableMonitor`
  pair at all; `has_txm` already reasons about this
  (`scripts/boot_artifacts.py:76-88`).

Do **not** filter to only the images this boot uploads. The ticket is one
manifest covering every component in the request, and `get_tss_response` does
not set `_OnlyFWComponents` (only `get_preboard_manifest` does,
`src/idevicerestore.c:2316`). Requesting a subset risks an `ApImg4Ticket` whose
manifest omits a `Digest` some later upload needs.

### 3.5 Which identity to select, without duplicating Swift

`FirmwareWorkflowContext.load` picks exactly one non-research erase identity
(`Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift:83-124`) and puts its
component-name → path map in the context (`components`). Python can therefore
identify that same identity **by its output**, without re-implementing the
variant rules:

1. Load `context.source / "BuildManifest.plist"`.
2. Keep identities whose `Manifest` maps each name to `Info.Path` exactly like
   `context.components` (same keys, same values), and whose `Info.DeviceClass`,
   `ApChipID`, `ApBoardID` match `context.tss`.
3. Require **exactly one** match. Zero or several is a hard failure — never
   "take the first".

That is fail-closed and does not restate the erase-variant predicate.
`scripts/rootfs.py:192-205` and `scripts/measure_guards.py:139-154` already
show Python reading `BuildManifest.plist`, so the dependency is established.

A request builder that has to *guess* the identity is the failure mode to avoid;
if the by-output match proves ambiguous, the fix belongs in the context
(carrying the identity), not in a heuristic here.

### 3.6 Why the request was refused (d331, 22H390)

On the d331 device Apple answered the hand-built `fw boot-rd` request with
`STATUS=8 MESSAGE=An internal error occurred.`, while `fw restore-cfw` through
the same loopback proxy succeeded. The hand-built body differed from what the
reference client puts on the wire in three ways. Sources are libtatsu
`src/tss.c` at `5d31f587710e30a1de07f47e6b5e47badef6b450`, called by
`vendor/idevicerestore/src/idevicerestore.c::get_tss_response` (`:2349-2538`).

1. **`@VersionInfo` was stale.** It read `libauthinstall-1.1.1`. libtatsu's
   `TSS_CLIENT_VERSION_STRING` is `"libauthinstall-"` concatenated with
   `AUTH_VERSION`, which is the hardcoded `#define "1104.0.9"` at `src/tss.c:47`
   (`:52` for the concatenation, `:130` where it is written), so the value the
   working path sends is `libauthinstall-1104.0.9`.
2. **The SEP nonce used the wrong wire key.** The request carried
   `ApSepNonce`. `tss_request_add_ap_img4_tags` copies `SepNonce`, and reads
   `ApSepNonce` only as a fallback parameter, writing it under the destination
   key `SepNonce` (`src/tss.c:375`). `ApSepNonce` at
   `src/idevicerestore.c:2430` is the parameter-side name.
3. **Parameters-only identity keys were sent.** The builder copied 63 identity
   keys. `tss_parameters_add_from_manifest` (`src/tss.c:190-334`) copies all of
   them into the *parameter* dict, but `get_tss_response` only ever calls
   `tss_request_add_common_tags` (`:2455`), `tss_request_add_ap_tags` (`:2463`)
   and `tss_request_add_ap_img4_tags` (`:2472`). Only these 13 of those keys are
   copied into the request: `Ap,OSEnvironment`, `Ap,OSLongVersion`,
   `Ap,OSReleaseType`, `Ap,ProductMarketingVersion`, `Ap,ProductType`,
   `Ap,SDKPlatform`, `Ap,Target`, `Ap,TargetType`, `Ap,Timestamp`
   (`src/tss.c:343-351`), `ApSecurityDomain` (`src/tss.c:441`), and
   `NeRDEpoch`, `PearlCertificationRootPub`, `AllowNeRDBoot` (`src/tss.c:376-378`).
   On the restore (`-e`) path Liter8 uses, `get_tss_response` calls none of the
   baseband, vinyl, cryptex or local-policy builders, so those keys never belong
   in the request. In `MODE_NORMAL` idevicerestore does add baseband and vinyl
   tags, but from the device's own preflight info
   (`vendor/idevicerestore/src/idevicerestore.c:2488-2511`), never from the
   BuildManifest `tss_parameters_add_from_manifest` keys. The eUICC retry is
   not a factor either way: the boot-rd proxy runs with `--no-euicc-retry` by
   design (`scripts/device_boot.py:352`, `scripts/fresh_ticket.py:191-193`,
   section 4.3).

Two things that were **already** correct must not be "fixed":

- `get_preboard_manifest` (`src/idevicerestore.c:2288-2346`) sets `0/0` plus
  `@APTicket=1` and `ApSecurityDomain=1` (`:2301-2307`), but it ends in
  `img4_create_local_manifest` (`:2338`) and never calls `tss_request_send`. It
  is a local-manifest builder, not the restore-ticket reference.
- The restore ticket carries `ApProductionMode = ApSecurityMode = 1`
  (`src/idevicerestore.c:2436`, `:2438`).

`Tests/python-workflow-tests.py::FreshTicketTests::test_request_key_set_matches_the_reference_client`
now pins the allow-list against a literal copy of the 13 ap_img4/common wire
keys, and `test_posted_body_carries_no_parameters_only_euicc_key` pins the
posted body's key set.

**UNVERIFIED on hardware.** These three drifts are real against the pinned
source, but nothing in this repo shows Apple's answer to the corrected body. The
fix needs one `fw boot-rd` cycle on the d331 device to confirm `STATUS=0`, and
no compatibility claim can rest on the unit tests alone.

---

## 4. Sending it, and the response

### 4.1 Transport

Reuse the shipped loopback proxy, as the design decides:
`scripts/restore_cfw.py:78-138` (`managed_tss_proxy`) starts
`scripts/tss_proxy.py` and yields a URL, and `scripts/tss_proxy.py:107-147`
forwards to `https://gs.apple.com/TSS/controller?action=2`
(`UPSTREAM_TSS_URL`, `scripts/tss_proxy.py:23`).

Ownership rules that already hold there and must hold here: the proxy is one
process per operation, publishes a `ready.json` with its own PID and an
ephemeral port (`scripts/tss_proxy.py:135-147`), and is stopped in a `finally`
(`scripts/restore_cfw.py:125-138`).

Request headers must match the working client — `Content-Type:
text/xml; charset=utf-8` (`scripts/tss_proxy.py:129`, libtatsu
`src/tss.c:1745-1747`).

### 4.2 Response shape

```
STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=<percent-encoded XML plist>
```

- Success is recognised by `MESSAGE=SUCCESS` or `STATUS=0`
  (`src/tss.c:1819-1826`).
- Failure carries `STATUS=<n>&MESSAGE=<text>` and no plist, e.g.
  `STATUS=168&MESSAGE=An internal error occurred.`
  (<https://github.com/libimobiledevice/idevicerestore/issues/629>).
- `ApImg4Ticket` is the `<data>` at the plist's top level
  (`src/tss.c:1925-1928`); `tss_response_get_ap_ticket` reads `APTicket`
  instead (`src/tss.c:1930-1932`), which is the Image3 name.

Decode with the shipped decoder, not a new one:
`scripts/apticket.py:50-99` (`_plist_from_tss_response`,
`ticket_from_tss_response`). It tries the body after `REQUEST_STRING=` raw and
then percent-decoded, publishes only when a value validates, and
`validate_im4m` (`scripts/apticket.py:27-48`) rejects a DER blob that is not an
`IM4M`.

Note a discrepancy worth remembering: libtatsu looks for a literal `<?xml` in
the raw response body (`src/tss.c:1875`). That only works when the plist is not
percent-encoded. Do not copy that assumption; `apticket.py` already handles both.

**An HTTP 200 from the proxy is not success.** The proxy forwards Apple's body
and status verbatim (`scripts/tss_proxy.py:126-130`), including failures. Read
`STATUS=` and require `0`.

### 4.3 Status 168 and the eUICC retry

A ramdisk request carries **no eUICC and no baseband tags**, because
idevicerestore only adds them when `client->mode == MODE_NORMAL`
(`src/idevicerestore.c:2479-2506`) via `tss_request_add_baseband_tags` and
`tss_request_add_vinyl_tags`. Status 168 is the server's reply to a request that
*has* eUICC/vinyl tags but is missing the values they require — from the
idevicerestore fix commit:

> "If the device does not report an EUICCChipID in its firmware preflight info,
> `plist_dict_copy_uint()` leaves the `eUICC,ChipID` value from the
> BuildManifest in place. The subsequent `>= 5` check would then still pass and
> `tss_request_add_vinyl_tags()` was called without the required `eUICC,EID`,
> `eUICC,RootKeyIdentifier` and Gold/Main nonce values, causing the TSS server to
> respond with STATUS=168."
>
> — <https://cgit.libimobiledevice.org/idevicerestore.git/commit/?id=8f209f9635e20b84b6eb41ce2e4ed5c0e59b38f9>

Consequences for this slice:

- 168 should not arise for an AP-only ramdisk request. If it does, that is a
  signal the request is wrong, not a prompt to inject eUICC fields.
- `scripts/tss_proxy.py:26-33` holds **fixed** `eUICC,EID` and
  `eUICC,RootKeyIdentifier` blobs, injected blindly on any 168
  (`scripts/tss_proxy.py:76-81`, `inject_euicc` at `:41-49`). Those values
  describe one specific eUICC. Reusing the proxy unchanged means a 168 on the
  ramdisk path would silently sign against another device's eUICC data.
- **Recommended:** reuse the proxy for transport and ticket publication, and
  treat any non-zero `STATUS` on the ramdisk path as a hard failure. If the
  retry must stay enabled for the restore path, it should be opt-in per
  invocation, not automatic.

---

## 5. SepNonce

`ApSepNonce` (the parameter-side name) is **optional**. Evidence:

- `tss_request_add_ap_img4_tags` copies `SepNonce`, or `ApSepNonce` when
  `SepNonce` is absent, with no failure when neither exists
  (`src/tss.c:375`).
- idevicerestore only adds it when the descriptor read succeeded:
  `get_sep_nonce(...)` then `if (sep_nonce) { set ApSepNonce }`
  (`src/idevicerestore.c:2426-2433`).
- In recovery, the read is the `SNON` string descriptor
  (`libirecovery.c:3307`, `:2189-2190`).

So: if `irecovery -q` prints a real `SNON:` hex value, include it under the wire
key `SepNonce` (libtatsu reads `ApSepNonce` only as its parameter-side fallback,
`src/tss.c:375`); if it prints `N/A` (`tools/irecovery.c:189-192`), omit the key.
Do not fail the boot because SNON was unavailable — but record which case
happened, because a SEP that rejects the boot later is one of the two outcomes
worth distinguishing.

**UNVERIFIED:** whether the n104/d331 restore-SEP accepts a ticket minted
without the `SepNonce` wire key. The RSEP ticket is part of the same manifest;
nothing in this repo shows a device run either way.

---

## 6. BNCH: proving the ticket matches the nonce

`liter8 img4 assert-nonce <img4> <nonce-hex>` already exists
(`Sources/Liter8CLI/ContainerCommands.swift:178-206`,
`Sources/Liter8Core/Firmware/IMG4Signing.swift:101-116`). Call it after every
`img4 create` and before the first upload of that artifact.

### 6.1 Where BNCH lives in the DER

```
IM4M                       SEQUENCE
  IA5String "IM4M"
  INTEGER   version
  SET                      <- manifest body
    <priv-tag MANB>        SEQUENCE
      IA5String "MANB"
      SET
        <priv-tag MANP>    SEQUENCE
          IA5String "MANP"
          SET
            <priv-tag BNCH>   SEQUENCE
              IA5String "BNCH"
              OCTET STRING    <- the APNonce, verbatim
            <priv-tag BORD>   SEQUENCE { IA5String "BORD", INTEGER }
            ...
```

Each property wrapper is a **private-class high-tag-number** element (first
octet `0xFF`) whose content is `SEQUENCE { IA5String <fourCC>, <value> }` —
**two children, no `SET` around the value**. Primary sources:

- `img4tool` walks exactly this to read a property:
  `getValFromIM4M` at
  <https://github.com/tihmstar/img4tool/blob/master/img4tool/img4tool.cpp>
  lines 901-937 — `im4m[2]` = body `SET`, its `[0]` = `priv[MANB]`, `manb[1]` =
  `SET`, its `[0]` = `priv[MANP]`, `manp[1]` = property `SET`, then for each
  entry `parsePrivTag` → `SEQUENCE { IA5String, value }` and `return ptag[1]`.
- `img4tool` builds the same shape for `IM4R`: `getIM4RFromGenerator` at the
  same file, lines 556-580, wraps `SEQUENCE { IA5String "BNCN", OCTET STRING }`
  in `genPrivTagForNumberWithPayload`.
- `printMANP` at the same file, lines 165-218, prints each property as
  `putPrivtag(privElem)` then the two children — which is why a real dump reads
  `BNCH: BNCH: <hex>`.
- The vendored C writer agrees on shape:
  `vendor/idevicerestore/src/img4.c:745-775` (`_manifest_write_key_value`).
- `BNCH` is a **hash-typed OCTET STRING**:
  <https://github.com/blacktop/ipsw/blob/master/pkg/img4/property.go> line 368
  (`PropTypeHash`), read from `asn1.TagOctetString`.

Note: `ipsw`'s *marshaller* wraps a value in a `SET`
(`pkg/img4/property.go`, `ManifestFormat`, lines 251-266), unlike both writers
above. That is an internal detail of ipsw's encoder. The layout to parse is the
one `img4tool` reads and `img4.c` writes.

### 6.2 BNCH == ApNonce, byte for byte

Despite the "boot nonce *hash*" name, the value stored for an A12+ restore ticket
is the nonce Apple was sent. Observed in an idevicerestore debug log:

```
Checking boot-nonce hash manifest BNCH: 31dd9941521a054d83b4d5c7304481d66f8c96da
ApNonce: 31dd9941521a054d83b4d5c7304481d66f8c96da
```

(<https://github.com/turdus-m3rula/bugTracker/issues/24>)

Do not confuse this with the *generator* relationship: when the nonce comes from
an NVRAM generator, `BNCH` is `SHA1(generator)` for 20-byte nonces and
`SHA384(generator)` otherwise (`img4tool.cpp:1239-1249`). Pre-A12 blobs store
generators; A12+ blobs store the ApNonce directly, which is why tools cannot
reverse a generator from an A12+ blob.

**UNVERIFIED:** the equality above is evidenced on an A9 device, not on A12.
The `assert-nonce` step exists precisely to make a mismatch fail on the host
instead of on the device, so keep it mandatory even after a successful run.

### 6.3 What the Swift code already does

`IMG4Signing.manifestNonce` / `assertNonce`
(`Sources/Liter8Core/Firmware/IMG4Signing.swift:70-116`) walks the manifest and
accepts any constructed element whose two children are `IA5String "BNCH"` and a
primitive value of 1-64 bytes (scan at `:147-177`, depth cap 12 at `:120`). It
requires **exactly one** match: zero throws "contains no BNCH", two throws
"contains N BNCH properties". That is the right shape for the layout in 6.1 and
does not hardcode a tag number or a depth.

`decodeNonceHex` (`:78-89`) rejects empty, odd-length, non-hex, and any `0x` or
sign prefix rather than repairing the string, so a typo cannot report a match.

Limits to be aware of, not bugs: the 1-64 byte value cap and the 12-level depth
cap are arbitrary-but-bounded, and a hypothetical
nonce outside them fails closed. The tests
(`Tests/Liter8CoreTests/Firmware/IMG4SigningTests.swift:84-250`) build the DER
by hand; they prove the parser against the documented layout, **not** against a
real Apple ticket, because none may be committed.

---

## 7. The upload and boot sequence

Reference: `vendor/idevicerestore/src/recovery.c:494-523`
(`recovery_send_kernelcache`):

| Line | Action |
| --- | --- |
| 505-508 | upload the kernelcache `IMG4` |
| 510 | `irecv_usb_control_transfer(client, 0x21, 1, 0, 0, 0, 0, 5000)` — zero-length class request |
| 512-518 | `setenv boot-args <client->restore_boot_args>` |
| 519 | `irecv_send_command_breq(client, "bootx", 1)` |

`boot-args` must be sent **immediately before** `bootx`, not at iBEC load time.
The literal comes from `context.bootArguments.restore`
(`Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift:10-22`, written from
`IBSSRamdiskResolver.bootArguments` at `:149-154`). Python must not contain the
string: the current literal lives only in
`Sources/Liter8Core/Resolvers/iBoot/IBSSModeResolvers.swift:142-146`.

### 7.1 `b_request` on `bootx`

`irevicerestore` sends `bootx` with `b_request = 1`. `irecovery -c bootx` sends
the same value, because the CLI derives it:

- `irecv_send_command_breq(client, cmd, irecv_command_is_breq(cmd))`
  (`tools/irecovery.c:356`, `:692`)
- `irecv_command_is_breq` returns 1 for `"go"`, `"bootx"`, `"reboot"`,
  `"memboot"` (`libirecovery.c:4989-5009`)
- `irecv_send_command` (no breq) is `irecv_send_command_breq(..., 0)`
  (`libirecovery.c:5161-5164`)

So `irecovery -c bootx` is equivalent to the reference and needs no new
mechanism.

### 7.2 Exit status of `bootx` proves nothing

`irecv_send_command_breq` swallows the errors a successful boot produces:

```c
static int irecv_command_error_is_accepted(irecv_error_t error, const char* command)
{
    if (error == IRECV_E_PIPE) return 1;
    return irecv_command_is_breq(command)
        && (error == IRECV_E_NO_DEVICE || error == IRECV_E_TIMEOUT || error == IRECV_E_USB_STATUS);
}
```

(`libirecovery.c:5012-5022`; applied at `:5143-5146`.)

`bootx` tears down the USB connection, so `NO_DEVICE`/`TIMEOUT`/`USB_STATUS` are
reported as success. `scripts/device_boot.py:186-191` already says so in a
comment and uses `_warn_if_host_tool_failed` (`:128-135`). Keep that, and do not
"fix" a non-zero status by retrying `bootx`.

### 7.3 Missing from the current script

`scripts/device_boot.py` does **not** send the `0x21,1` control transfer at
`recovery.c:510`, and does not send `setenv boot-args` at all. Both are new work
in this slice.

**UNVERIFIED (operator observation, not reproducible here):** that
`setenv boot-args` returns 0 while a following `printenv` shows nothing, i.e.
that the arguments may not take effect in this iBEC. Send them, record that they
were sent, and do not report them as applied.

---

## 8. What changes in the artifact set, and what breaks

### 8.1 get-rd publishes intermediates

`scripts/boot_artifacts.py:303-441` (`build_restore_boot`) currently signs
everything from `LITER8_AP_TICKET`
(`ticket_from_environment`, `:110-121`). It must instead publish the patched
`IM4P` intermediates plus a raw `iBSS`, with no ticket anywhere.

The largest single change is
`scripts/sshrd.py:93` `build_sshrd(context, ticket, output)`: it ends with
`create_img4(context, expanded_im4p, ticket, output)`
(`scripts/sshrd.py:167-168`). It has to stop signing and return the expanded
`IM4P` path instead. Its caller in `build_restore_boot` is the only in-repo
user besides the tests.

`scripts/device_boot.py:87-124` (`validate_boot_set`) derives required filenames
from `firmware_sequence` and checks each against `liter8-boot.json`. Under the
new manifest it must check `source path + sha256` per member rather than
`bytes + sha256` of a signed artifact, and it must keep rejecting:
wrong `profileID`, wrong `mode`, a missing member, a changed member, an
unsupported schema.

### 8.2 Context schema 2 → 3

`scripts/liter8_workflow.py:115-116` rejects anything but 2. Swift now writes 3
with two new required blocks (`FirmwareWorkflowContext.swift:56`, `:68-74`):

```json
"bootArguments": {"restore": "<literal>", "normal": "<literal>"},
"tss": {"productType": "...", "deviceClass": "...", "boardID": 26,
        "chipID": 32800, "build": "...", "productVersion": "..."}
```

Note `bootArguments` has **both** keys, not only `restore`. Validate every key
strictly and fail on absence — a missing key means an old launcher, which is
exactly the case that must not silently fall back to a Python literal.

### 8.3 Existing tests that will fail or need extending

All Python coverage is in `Tests/python-workflow-tests.py`; no other file under
`Tests/` imports these modules.

Imports that pin the current signatures — lines 33-66 (`boot_artifacts`,
`device_boot`, `sshrd`, `restore_cfw.managed_tss_proxy`, `tss_proxy.inject_euicc`,
`apticket`).

| Test | Line | Why it breaks |
| --- | --- | --- |
| `ContextTests.setUp` fixture | 316 | writes `"schema": 2` and no `bootArguments`/`tss` |
| `test_boot_manifest_rejects_wrong_mode_and_modified_artifacts` | 1631 | asserts `validate_boot_set` behaviour and `iBEC.img4` name |
| `test_normal_boot_manifest_records_the_public_kernel_plan` | 1642 | reads `liter8-boot.json` |
| `test_normal_boot_manifest_records_the_txm_plan` | 1648 | same |
| `test_normal_boot_is_built_for_function_hooks` | 1659 | `normal_boot_plans` |
| `test_no_txm_plan_without_txm_in_the_identity` | 1663 | `has_txm` |
| `test_normal_boot_plans_with_explicit_tfp0` | 1667 | `normal_boot_plans` |
| `test_boot_sequence_uses_only_firmware_in_the_identity` | 1673 | `selected_firmware_sequence` |
| `test_rejects_an_identity_missing_firmware_common_to_every_board` | 1693 | `selected_firmware_sequence` |
| `test_optional_firmware_is_optional_only_where_the_profile_says_so` | 1724 | same |
| `test_d331_optional_list_is_exactly_sptm_and_pmp` | 1753 | d331 profile expectation |
| `test_rejects_an_optional_list_naming_firmware_that_is_not_passthrough` | 1798 | same |
| `test_rejects_an_identity_missing_the_selected_trust_cache` | 1807 | same |
| `test_static_trust_cache_is_profile_selected_for_normal_boot_only` | 1821 | same |
| `test_rejects_partial_sptm_txm_boot_chain` | 1840 | `has_txm` |
| `test_restore_boot_sequence_sends_ramdisk_before_devicetree` | 1852 | patches `device_boot.run` / `subprocess.run`; asserts `iBEC.img4`, `DeviceTree.img4`, `RestoreRamdisk.img4` and that the last command is `irecovery -c bootx`. A TSS call inserted into `boot()` will break it unless the ticket step is injected and mocked. |
| `make_boot_set` helper | 1873-1926 | `write_boot_manifest(..., kernel_plan=, txm_plan=)` and artifact names |
| `test_restore_owns_tss_proxy_lifecycle` | 792 | `managed_tss_proxy` contract |
| `test_apticket_is_extracted_from_tss_and_completed_restore_log` | 850 | `ticket_from_tss_response` |
| `test_apticket_rejects_truncated_or_non_im4m_der` | 879 | `validate_im4m` |

New coverage this slice needs: a nonce read from a synthetic `irecovery -q`
output including the `N/A` case and the odd-length case; a request built from a
synthetic identity, asserted key-by-key; a 168 response failing closed; an
`ApImg4Ticket` whose `BNCH` differs from the nonce aborting **before** the first
upload; and `boot-args` sent between the kernel upload and `bootx`.

---

## 9. Open questions this document does not answer

1. A12 (T8020) ApNonce byte length. Use `hexlen / 2`; do not assume 32.
2. Whether the `SepNonce` wire key may be omitted for the restore SEP on A12
   (section 5).
3. Whether BNCH equals the ApNonce verbatim on A12, not only on the A9 evidence
   in section 6.2.
4. Why `recovery.c:510`'s zero-length `0x21,1` control transfer precedes the
   `setenv`. No source explains it; match the reference and do not claim it is
   required.
5. Whether host-set `boot-args` actually reach the ramdisk kernel on this iBEC
   (section 7.3).
