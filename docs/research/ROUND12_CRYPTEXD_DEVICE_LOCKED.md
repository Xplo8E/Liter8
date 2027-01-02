# Round 12: cryptexd reports "device is locked" while the phone is unlocked

> **Status update (2026-12-30):** In Round 17 (`3bdc1f9`), `hw.jetsam_properties_product_type` was corrected from `"iPhone12,5"` to `"D431"` so `24B156` `/sbin/launchd` initializes all jetsam categories from `com.apple.jetsamproperties.D431.plist` (verified on `launchctl print`). Re-testing with a stored `com.apple.MobileAsset.DDI` (`ddi-bak-20261229233924`) restored remains pending; see [ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH](ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH.md). Historical Round 12 notes follow below.

**Date:** 2026-12-23
**Target:** iPhone XS Max (`iPhone11,6`, `d331pap`, A12), iOS 27.2.1 (`24B156`) userland on the hybrid `22H390` (`xnu-11417.140.69.706.66~1`, `Darwin 24.6.0`) boot chain, RootHide (`<jbroot>`), booted with repo artifacts carrying the Round 11 kernel payloads.
**Scope:** read-only static + live-device research. No source edits, no device mutation, no reboot, no daemon restart.
**Status:** **PASS** — root cause identified; fix proposed but not yet device-verified.

---

## 1. Verdict table

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| 1 | `cryptexd`'s DDI trust-cache load fails because kernel AMFI `loadTrustCacheWithExternalManifest` calls `deviceUnlocked()`, whose kernel-side AKS "extended lock state" query returns `0xe00002f0` (`kIOReturnNotFound`), so AMFI fails closed with `0xe00002d8` (`kIOReturnNotReady`). This is not a real device-lock state and not a cryptexd ABI bug. | High (blocks DDI/trust-cache load, USB device mode) | **root-caused** |
| 2 | `cryptexd` maps `0xe00002d8` through `__IOErrorGetErrno` → `errno 6` (ENXIO), classifies posix code 6 as "device is locked", then waits on `MKBEventsRegister` for a keybag lock-state transition. The userland AKS shim (`KernelAKSSelector7PassthroughResolver`) returns a static `sls=3` state, so `MKBGetDeviceLockState()` is always `3` (not `0`); no unlock event is ever fired, leaving `bootstrap` / `com.apple.MobileAsset.DDI` / `Bootstrap cryptexd` os_transactions open and blocking `lockdownd`'s cryptex query behind cryptexd's bootstrap barrier. | High (hang/deadlock of bootstrap barrier) | **root-caused** |
| 3 | The root cause is in AMFI's lock gate, and Apple exposes a per-boot DeviceTree switch for exactly this gate: `/chosen/amfi-allows-trust-cache-load = <00000000>` on the live device. Setting it to `<01000000>` in the hybrid DeviceTree plan makes AMFI skip `deviceUnlocked()` in both trust-cache load paths while keeping the IM4M/trust-cache validation. | — | **root-caused; fix proposed (not yet boot-tested)** |
| 4 | Whether the DDI trust cache itself validates and loads once the lock gate is removed (IM4M/AppleImage4 path on this hybrid). | — | **unverified** (needs reboot with rebuilt DT + DDI present) |
| 5 | Exact name/symbol of the `kks_services_t` entry at offset `+0xf8` that AMFI invokes (most likely the kernel-side equivalent of `aks_get_extended_device_state`/extended lock state). Error code `0xe00002f0` and the AMFI log string are proven; the entry's own label is not mapped from the AKS export table. | Low (report precision only) | **narrowed** |

---

## 2. Answers to the four questions

1. **Which API/IOKit call returns `0xe00002d8`, and what lock state does it query?**
   - `[STATIC]` `cryptexd` (`__amfi_load_trust_cache`, `0x100034f58`..`0x1000357d8`, in `24B156 /usr/libexec/cryptexd`):
     - `IOServiceMatching("AppleMobileFileIntegrity")` → `IOServiceGetMatchingService` → `IOServiceOpen` (`0x100034fe8..0x100035278`).
     - `IOConnectCallMethod(connection, selector=7, scalarInput=NULL, scalarInputCnt=0, structInput=trustcache+im4m mmap, structInputCnt=..., NULL,0,NULL,0)` at `0x1000354bc..0x1000354e0`.
     - On nonzero return, `__IOErrorGetErrno` (`0x100015c24`) maps `0xe00002d8` (`kIOReturnNotReady`, `IOReturn.h` `iokit_common_err(0x2d8)`) → `errno 6` (table entry index `0x1b` → `mov w0,#6; ret` at `0x100015c9c`). It then creates CFError domain `com.apple.security.cryptex.posix`, code `6` (log text comes from `[6: Device not configured]`).
     - In `__quire_bootstrap_trust_cache` (`0x10003c688`), a `com.apple.security.cryptex.posix` error with code `6` is logged as `"%{public}s: failed to load trust cache: device is locked"` (`0x10003c870..0x10003c8e4`).
   - `[STATIC]` Kernel side (`22H390` `com.apple.driver.AppleMobileFileIntegrity`, extracted from `kernelcache.release.iPhone11,2_4_6`):
     - `loadTrustCacheWithExternalManifest` at `0xfffffff00918ae94` is entered for the external-manifest (selector-7 struct input) path. It calls `deviceUnlocked(NULL)` at `0xfffffff00918af00` unless the global byte at `0xfffffff007c246b8` is nonzero (`ldrb w8,[x8,#0x6b8]; tbnz w8,#0,0x918af08`).
     - `deviceUnlocked(bool *)` at `0xfffffff009187c30` obtains `AKS_services()` (`0xfffffff0091901dc` looks up the `AKSKernelServices` IORegistry property), then invokes the function pointer at object offset `+0xf8` with `x0=0` and an output struct (`0xfffffff009187c7c..0xfffffff009187c8c`). That is the kernel-side AKS extended lock-state query.
     - On nonzero result it logs `"%s: error %d when querying AKS for extended lock state, failing."` and returns `0` (`0xfffffff009187c90..0xfffffff009187d0c`).
     - The returned error is **`0xe00002f0`** (`kIOReturnNotFound`; `-536870160`). `[LOG]` live kernel log below confirms this exact log line and error.
     - Failing closed, `loadTrustCacheWithExternalManifest` logs `"%s: loading trust caches disallowed by system state"` and returns `0xe00002d8` (`kIOReturnNotReady`) (`0xfffffff00918af68..0xfffffff00918af88`).
     - So the lock state queried is the **kernel AKS extended device lock state** (not MobileKeyBag's userland lock state, and not the same call as the shimmed `AKSUserClient::externalMethod`).

2. **What does it return live right now?**
   - `[HW]` Current device `/chosen` node (read via `ioreg -p IODeviceTree -l -w0`): `"amfi-allows-trust-cache-load" = <00000000>`, `"ephemeral-storage" = <01000000>`, `"no-effaceable-storage" = <01000000>`, `"unique-model" = <"D331pAP">`.
   - `[LOG]` Captured live unified log from the 22:11:37 boot attempt (`/tmp/r12logs/osl3.txt` lines 3831–3840):
     ```text
     cryptexd[28159]: com.apple.MobileAsset.DDI: faccessat(.trustcache-loaded): [2: No such file or directory]
     cryptexd[28159]: com.apple.MobileAsset.DDI: loading trust cache
     cryptexd[28159]: load trust cache: 0xe00002d8 [6: Device not configured]
     cryptexd[28159]: com.apple.MobileAsset.DDI: failed to load trust cache: device is locked
     cryptexd[28159]: com.apple.MobileAsset.DDI: initial unlock state: 1
     kernel_task[0]: static IOReturn AppleMobileFileIntegrityUserClient::loadTrustCache(...): PID 28159 is requesting a trust cache load
     kernel_task[0]: boolean_t deviceUnlocked(bool *): error -536870160 when querying AKS for extended lock state, failing.
     kernel_task[0]: loadTrustCacheWithExternalManifest: loading trust caches disallowed by system state
     ```
   - `[LOG]` Same captured boot: `UserEventAgent`: `deviceUnlockedSinceBoot 1, MKBDeviceUnlockedSinceBoot 1, deviceLockState 3, deviceIsUnlocked 0` (`osl_full3.txt` line 4115793).
   - `[HW]` Current live state today (after the DDI cryptex was moved aside by finalize): `codex.system/cryptex/` is empty; no DDI cryptex is currently present, so cryptexd has nothing to load at this moment. The failure reproduces on every boot/load attempt whenever a DDI cryptex is present, and on any cryptexd restart with a pending cryptex. Current live values only need a reboot with the patched DT to test.

3. **Why is it wrong on this hybrid?**
   - `[STATIC]` AMFI's `deviceUnlocked` works as designed; it takes the hardware SEP/AKS lock state via `AKSKernelServices`. Under the hybrid `normalHybridSEP` DeviceTree (`/chosen/ephemeral-storage=1`, `/defaults/no-effaceable-storage=1`, `/defaults/content-protect` removed), SEPOS has no persistent device keybag. The AKS extended lock-state query therefore fails with `0xe00002f0` (`kIOReturnNotFound`, SEPOS `-3` mapping documented in `2026-12-19-hybrid27-aks-sel17.md`), not because the phone is locked.
   - `[STATIC]` AMFI also checks the DeviceTree property `/chosen/amfi-allows-trust-cache-load` at init (`0xfffffff00918ad3c..0xfffffff00918ae84`); it is parsed as a 4-byte OSData (`cmp w0,#0x4`; `ldr w8,[bytes]`), and its nonzero test sets the same global byte `0xfffffff007c246b8` that both trust-cache load paths check before calling `deviceUnlocked`. On the live device this property is `<00000000>`, so the gate is active.
   - `[STATIC]` `24B156` AMFI retains the same `amfi-allows-trust-cache-load` property name/string and "loading trust caches disallowed by system state" message, so this is Apple's standing knob, not a 22H390-only invention.
   - `[INFER]` Therefore the correct hybrid fix is to turn on Apple's `/chosen/amfi-allows-trust-cache-load` switch for the hybrid DeviceTree; no kernel opcode patch is required, and it does not weaken code-signing validation (AMFI still runs the trust cache/manifest validation in `0xfffffff008362d0c`; only the pre-validation lock-state gate is bypassed, and the caller must still pass the `com.apple.private.amfi.can-load-trust-cache` entitlement check in `AppleMobileFileIntegrityUserClient::loadTrustCache`).

4. **Is cryptexd waiting forever on unlock stock behavior, and what notification does it wait for?**
   - `[STATIC]` Yes, the retry-on-unlock behavior is stock cryptexd:
     - `__quire_bootstrap_trust_cache` after posix error 6 logs "device is locked", creates a `DISPATCH_SOURCE_TYPE_DATA_ADD` source, registers a `MKBEventsRegister` handler, and examines `MKBDeviceUnlockedSinceBoot()` / `MKBGetDeviceLockState(NULL)` to debounce a race (`"initial unlock state: %d"`, `"keybag unlocked; firing source"`, `"device unlocked during race window; firing source"`, `"first unlock during race window; firing source"`).
     - The `MKBEventsRegister` handler block (`0x10003e6d4`) calls `MKBGetDeviceLockState(NULL)`; only if it returns `0` does it merge data into the dispatch source. The source's event handler (`0x10003e5ec`, `"lock state source fired"`) cancels the source, calls `MKBEventsUnregister`, and retries `__quire_bootstrap_trust_cache`.
   - `[STATIC]` On this boot `MKBDeviceUnlockedSinceBoot = 1`, but `MKBGetDeviceLockState = 3` (from the userspace AKS shim returning the static `sls=3` DER state; `1..3` hits the "activate source and wait" branch at `0x10003cc40..0x10003cc50`, not the "fire source" branch). Because the shim's state never transitions and no real keybag event is produced, the notification never fires. This is why cryptexd holds the bootstrap barrier/transactions forever, and why a cryptexd restart while the phone is unlocked still logs "device is locked".

---

## 3. Root cause

**Root cause:** Blocking of AMFI trust-cache loads by a kernel-side lock-state gate that cannot succeed on the hybrid boot because the hybrid DeviceTree deliberately removes the SEP persistent keybag state.

Mechanism:
1. `cryptexd` → `__amfi_load_trust_cache` → `IOConnectCallMethod(AppleMobileFileIntegrity, selector 7, trustcache+im4m)`.
2. Kernel AMFI `loadTrustCacheWithExternalManifest` checks global `amfi_allows_trust_cache_load` (byte `0x7c246b8`).
   - `0` (current, read from `/chosen/amfi-allows-trust-cache-load = <00000000>` at AMFI init) → calls `deviceUnlocked()`.
   - `deviceUnlocked()` → `AKSKernelServices` `+0xf8` (extended lock-state query) → `-536870160` = `0xe00002f0` (`kIOReturnNotFound`), because hybrid SEP has no persistent device keybag.
   - AMFI logs `... error -536870160 ... failing.` and `loadTrustCacheWithExternalManifest: loading trust caches disallowed by system state`, returns `0xe00002d8` (`kIOReturnNotReady`).
3. `cryptexd` maps `kIOReturnNotReady` to `errno 6` and mislabels it "device is locked"; it sets up an MKB retry source and waits for an unlock notification. The userland AKS shim reports static lock state `3`, so the notification never fires; the DDI cryptex bootstrap never completes.

Not a firmware identity, entitlement, archive path, or userland ABI mismatch on this path:
- AMFI log confirms the request reached `AppleMobileFileIntegrityUserClient::loadTrustCache` and passed the entitlement check.
- `cryptexd`'s `MKBDeviceUnlockedSinceBoot = 1` and the kernel error `0xe00002f0` are independent of the 24B156 userland AKS shim (the failing query is kernel-to-AKS, not the selector 7/17/35 externalMethod path).

---

## 4. Proposed fix (smallest correct change at the owning layer)

**File:** `Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift`
**Function:** `operations(for:root:)` (around lines 203–212)
**Change:** In `case .normalHybridSEP`, add:
```swift
.set(nodePath: "/chosen", property: "amfi-allows-trust-cache-load", value: littleEndianOne),
```
alongside the existing `/chosen/ephemeral-storage` set. Keep `.normal`, `.normalWithSEP`, and `.restore` unchanged.

**Why this is semantic, not a fixed offset:**
- The property name and 4-byte OSData value layout are derived from the `22H390` `AppleMobileFileIntegrity` code that reads `/chosen` (strings `"/chosen"`, `"amfi-allows-trust-cache-load"`, log `"AMFI: amfi-allows-trust-cache-load has unexpected size (%u)."`, `0xfffffff00918ad3c..0xfffffff00918ae2c`), and the property is already present on the live device (`<00000000>`).
- The DeviceTree patcher's `.set` operation replaces existing values in place (same 4-byte length; disposition `.updated`), keeps lossless parse/serialize and immediate `verify()` intact, and stays idempotent.
- It removes the need for any kernel instruction patch: AMFI still checks the entitlement, still runs trust-cache/IM4M validation (`0xfffffff008362d0c`), and only skips the lock-state predicate in both trust-cache load paths (`ldrb w8,[x8,#0x6b8]` at `0x918aef4` and `0x918b154`).

**Files/tests that must be updated with it:**
- `Tests/Liter8CoreTests/Resolvers/DeviceTree/DeviceTreeAndIM4PTests.swift`:
  - `testNormalHybridSEPDeviceTreeDerivesUniqueModelFromCompatible`: synthetic tree currently uses `chosen: []` and asserts an exact 4-change list; add the property (ideally `("amfi-allows-trust-cache-load", littleEndianOne)`→expect `.updated` when input has `<00000000>`), and assert the parsed output equals little-endian `1`.
  - `testNormalHybridSEPDeviceTreeGuardsInvalidAndMismatchedUniqueModel`: add the property to the `chosen` lists of the `missingUM`/`mismatchedUM` synthetic trees (or place the new `.set` after `unique-model` in the plan if preserving the exact failure-order assertion is desired), and assert `.normalWithSEP` does **not** gain the property.
  - Add a direct assertion that a DeviceTree with `<00000000>` patches to `<01000000>` and re-verifies idempotently.
- No Python boot-artifact test change is required (`boot_artifacts_sep_tests.py` only checks the plan name `normal-hybrid-sep`), but a workflow test that checks the DT patch invocation remains green.

**Regression risk:**
- Only `.normalHybridSEP` (hybrid normal boots with SEP, i.e. the affected boot path) changes; non-hybrid `normal`, `normal-sep`, and `restore` DeviceTrees are untouched.
- Trust-cache loads are allowed even if the AKS lock state would report locked. On this hybrid, lock state is already synthetic (shim always returns `sls=3`), and the only callers that can reach `loadTrustCache` are entitled processes (`com.apple.private.amfi.can-load-trust-cache`, e.g. cryptexd). Trust-cache signature/IM4M validation still runs.
- The property is read once during AMFI initialization (`0x91936e8 → 0x918acd8`), so the fix takes effect on the next boot with the rebuilt DeviceTree; it does not make an already-booted phone load DDI without reboot.
- Does not change the `KernelHybridAKSPassthroughResolver` behavior or kernel patch record counts/hashes, so existing boot-hybrid-sep fixture/kernel-patch expectations are unaffected.

---

## 5. Smallest discriminating on-device test (operator action; not executed here)

1. Rebuild the hybrid boot artifacts after the DeviceTree change (no reboot performed by this agent).
2. Ensure a known-good DDI cryptex is present under `/private/var/db/com.apple.security.cryptexd/codex.system/cryptex/com.apple.MobileAsset.DDI` (or reinstall via Xcode; do not do this automatically).
3. Reboot with the rebuilt DeviceTree and capture `l8oslog --debug` from early boot.
4. **PASS** if: kernel/AMFI log no longer contains `loadTrustCacheWithExternalManifest: loading trust caches disallowed by system state`, cryptexd does not log `failed to load trust cache: device is locked`, `com.apple.MobileAsset.DDI` bootstrap completes, the `bootstrap`/`Bootstrap cryptexd` os_transactions disappear, and lockdownd's cryptex list/USB device mode comes up.
5. **If AMFI allows the load but the trust cache still fails**, capture the next AMFI/cryptexd error code (this would be finding 4 above, IM4M/validation on hybrid) before changing any further code.

---

## 6. Evidence inventory

- `[STATIC]` `24B156 /usr/libexec/cryptexd`: `__amfi_load_trust_cache` `0x100034f58`..`0x1000357d8`; selector `7` `IOConnectCallMethod` at `0x1000354bc`; `__IOErrorGetErrno` `0x100015c24`; posix error code `6` → "device is locked" at `0x10003c870`; `__quire_bootstrap_trust_cache` `0x10003c688`; `MKBEventsRegister` handler `0x10003e6d4`; "lock state source fired" handler `0x10003e5ec`.
- `[STATIC]` `22H390` `com.apple.driver.AppleMobileFileIntegrity`: `loadTrustCacheWithExternalManifest` `0xfffffff00918ae94`; `deviceUnlocked` `0xfffffff009187c30`; `AKS_services` `0xfffffff0091901dc`; AMFI init `/chosen/amfi-allows-trust-cache-load` reader `0xfffffff00918ad3c..0xfffffff00918ae84`; global `0xfffffff007c246b8`; load gate reads at `0xfffffff00918aef4` and `0xfffffff00918b154`.
- `[STATIC]` `22H390` `com.apple.driver.AppleSEPKeyStore`: `AKSKernelServices` property published (`0x934f0b8`, string at file offset `0xcd4`); `AKSFileSystemKeyServices` / `AKSFileVaultServices` alongside.
- `[LOG]` `/tmp/r12logs/osl3.txt` lines 3831–3840 (cryptexd + kernel AMFI + deviceUnlocked error), and `/tmp/r12logs/osl_full3.txt` line 4115793 (`deviceLockState 3`).
- `[HW]` Live `ioreg -p IODeviceTree` `/chosen` values (2026-12-23 ~09:48): `amfi-allows-trust-cache-load=<00000000>`, `ephemeral-storage=<01000000>`, `no-effaceable-storage=<01000000>`, `unique-model=<"D331pAP">`. Current `codex.system/cryptex/` empty (DDI moved aside); no daemon restarts, no writes performed.

## 7. Limits / not verified

- No reboot, no DeviceTree rebuild, no device probe binary installed, no daemon restart performed (per hard limits).
- The `kks_services_t` `+0xf8` entry was proven by AMFI disassembly/log/error code, but its exported symbol name was not mapped (marked **narrowed** in verdict table).
- Whether IM4M/trust-cache validation succeeds after the lock gate is bypassed is **unverified** until the smallest test above is run on hardware.
- No source files were edited in this slice; only this report file was written.

## Round 12 implementation

- `Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift`: the `.normalHybridSEP` plan now sets `/chosen/amfi-allows-trust-cache-load = <01000000>` next to `/chosen/ephemeral-storage`. `.normal`, `.normalWithSEP` and `.restore` are unchanged.
- Tests: `DeviceTreeAndIM4PTests` asserts the hybrid change list, the parsed value, idempotence, an in-place `.updated` from the stock 4-byte zero, and that `.normalWithSEP` neither adds nor changes the switch. `swift test --filter DeviceTree`: exit 0 (both hybrid tests pass; the n104 real-fixture tests skip because those private inputs are absent).
- Real 22H390 `DeviceTree.d331pap.im4p` payload: `liter8 apply devicetree normal-hybrid-sep` exits 0 and reports `/chosen/amfi-allows-trust-cache-load [updated]`; the output holds `<01000000>`; a second apply is byte-identical.
- Needs the device: boot the rebuilt set, then with a stored DDI present the kernel log must not contain `loading trust caches disallowed by system state` and cryptexd must not log `failed to load trust cache: device is locked`; USB must come up. If AMFI now allows the load but validation fails, record that error code before changing anything else.
