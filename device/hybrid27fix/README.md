# `l8hybrid27.dylib` (`device/hybrid27fix/`)

Opt-in, marker-gated, pure-C compatibility interposer for running an iOS 27
userland above the A12 iOS 18.7.12 (`22H390`, `xnu-11417`) kernel.

## PPL Safety

`22H390` `T8020` boots under PPL (`PMAP_CS`) without `kernel-codesign-invalid`,
so inline code-page patching (`MSHookFunction` / `EKHook`) faults with
`CODESIGNING / Invalid Page`. `l8hybrid27.dylib` is pure C, links only
`IOKit.framework` and `libSystem.B.dylib` (no `Foundation` or `libobjc`), and
uses dyld `__DATA,__interpose` (`DYLD_INTERPOSE`) exclusively without modifying
any executable pages.

## Activation & Deactivation

- **Marker path:** `/private/var/jb/.liter8-hybrid27` (must be a root-owned
  regular file with no group/other write bits).
- **Pass-through invariant:** When the marker is absent, unreadable
  (`access(marker, F_OK) != 0`), or untrusted, all interposed calls forward
  immediately to the stock system implementation with zero side effects.
- **Optional product override:** `/private/var/jb/.liter8-hybrid27-product`
  (root-owned regular file, non-group/other-writable, valid non-whitespace
  printable ASCII without `/` or `..`, bounded to `1..63` bytes after trailing
  newline trimming; defaults to `"iPhone12,5"` on absence or validation
  failure).
- **Host-test-only overrides:** `LITER8_HYBRID27_MARKER_PATH` and
  `LITER8_HYBRID27_PRODUCT_PATH` exist only inside `#ifdef LITER8_HYBRID27_TEST`
  and are absent from the production dylib.

## Interposed Functions

1. **`sysctlbyname`**
   - Always invokes stock `sysctlbyname` first. If stock succeeds or fails with
     any `errno` other than `ENOENT`, returns the stock result untouched.
   - Only when the marker is active and stock returned `-1` with `errno == ENOENT`:
     - `"hw.jetsam_properties_product_type"` (read-only `newp == NULL`):
       synthesizes `"iPhone12,5"` (or validated `.liter8-hybrid27-product`
       value) honoring POSIX `oldlenp == NULL` (`EINVAL`), `oldp == NULL` (size
       query), and short-buffer `ENOMEM` semantics.
     - `"hw.mempath"` (`CTLTYPE_STRING`, format `"A"`): `24A446` `/sbin/launchd`
       writes the selected JetsamProperties path (`newp != NULL`) and aborts
       PID 1 via `_abort_with_reason(7, 1, ...)` if the call fails. Read-only
       queries (`newp == NULL`) synthesize NUL-terminated `"1"` (or the stored
       in-process value after a write); valid writes (`0 < newlen <= 1024`)
       succeed and store the path.
     - All other sysctls preserve `errno == ENOENT` and return `-1` untouched.
2. **`IOConnectCallMethod` & `IOConnectCallScalarMethod`**
   - Always invokes stock `IOConnectCall*` first.
   - Only when the marker is active, stock returns `kIOReturnBadArgument`
     (`0xe00002c2`), `selector == 12` (`0x0c`, AppleKeyStore `aks_unlock_bag`),
     `inputCnt == 5`, `input != NULL` (with `inputStruct == NULL` and
     `inputStructCnt == 0` for `IOConnectCallMethod`), and the port conforms to
     `AppleKeyStoreUserClient` or its service conforms to `AppleKeyStore`:
     retries with `inputCnt = 4` (for iOS 26.x / `vphone-cli` compatibility)
     and, if `4` also returns `kIOReturnBadArgument`, retries once with
     `inputCnt = 3` (matching `22H390` `AppleSEPKeyStore.kext` selector 12,
     which checks `scalarInputCount == 3`).
   - Non-AKS clients, other selectors, other input counts, and non-`kIOReturnBadArgument`
     errors pass through untouched.
3. **`IOServiceMatching`**
   - Always forwards straight to stock `IOServiceMatching(name)` unless the
     marker is active and `name` is exactly `"AHSFirmwareReadyNotifier"`.
   - `24B156` `AudioToolbox` (`HapticServerManager::Initialize`) queries
     `"AHSFirmwareReadyNotifier"` via `IOServiceGetMatchingService` and
     `IOServiceAddMatchingNotification(..., "IOServiceFirstMatch", ...)` solely
     as a presence signal (`IOObjectRelease` + `setFWReady(true)`), blocking
     `com.apple.audio.hapticd` activation on `22H390` `AppleHapticsSupportCallan`
     (`AppleHapticsSupport-9.21`), which lacks that class.
   - When the marker is active, probes `"AHSFirmwareReadyNotifier"` first
     (preserving real `AHSFirmwareReadyNotifier` on `AppleHapticsSupportLEAP`
     kernels) and only falls back to `"AppleHapticsSupportCallan"` when
     `"AHSFirmwareReadyNotifier"` is absent and `"AppleHapticsSupportCallan"` is
     live.

## Build & Host Verification

```sh
# Host self-test only (no iOS SDK or device required)
bash device/hybrid27fix/build.sh --host-test-only
python3 Tests/l8hybrid27-tests.py

# Full universal arm64+arm64e iOS dylib build (install_name /usr/lib/l8hybrid27.dylib)
bash device/hybrid27fix/build.sh
```

## Unverified Hardware Status

All checks to date are host unit/stub tests and iPhoneOS SDK Mach-O/signature
verifications. Behavior inside real PID 1 `/sbin/launchd` (including Data
volume `/private/var/jb` mount timing relative to early `launchd` Jetsam
setup) and live `22H390` hardware `AppleKeyStore` / SEPOS `aks_unlock_bag`
execution remains **unverified on device**.
