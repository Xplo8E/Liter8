# Hybrid iOS 27 (24B156) on 22H390: SEP `session_uid = -1` Analysis & 12-Shim ABI Audit

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`), `22H390` kernel (`kernelcache.release.iPhone11,2_4_6`) + `24B156` userland donor (`boot-hybrid-sep`)

---

## 1. Executive Summary

1. **SEP / AKS bug (`"AppleSEPKeyStore":7832: unexpected session uid: -1` / `sel: 35 ret: e00002c2` / `BiomeFoundation: -536870206`):**
   - Disassembly of `24B156` `BiomeFoundation`, `securityd`, `keybagd`, and `22H390` `AppleSEPKeyStore` proves callers pass **`handle == -3`** (`session_keybag_handle`), **not** `handle == -1`.
   - The `-1` in `"AppleSEPKeyStore":7832:<pid>: unexpected session uid: -1` is the return value of kernel `current_persona_get()` when userland daemons (`SpringBoard`, `backboardd`, `chronod`, `duetexpertd`, `coreduetd`, `contextstored`, `biomed`) run without an attached kernel persona.
   - Updated `KernelHybridAKSPassthroughResolver` (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift`) to intercept canonical signed 32-bit `handle == -3` alongside `0` and `<= -10` for selectors `{7, 17, 35}`, while leaving `-9..-4`, `-2`, `-1`, positive `l8sepbag` handles (`> 0`), non-canonical 64-bit values, and all other selectors passing through to hardware SEPOS. Non-hybrid `boot-sep` stays byte-for-byte unchanged (`274` records).

2. **ObjC encoding bug (`l8roothidehooks` `FBSystemService` `Vv@:@@@@@?`) & 12-shim `24B156` ABI audit:**
   - Audited all 12 shims against `24B156` DSC frameworks and `141-09290-223.dmg` standalone daemons.
   - Confirmed `24B156` `FrontBoard.framework` changed `-[FBSystemService openApplication:withOptions:originator:requestID:completion:]` to `- (oneway void)...` (`Vv@:@@@@@?`), matching the live phone error (`encoding is Vv@:@@@@@?, expected v@:@@@@@?; not hooked`, `svc=0`).
   - Updated `device/roothidehooks/l8roothidehooks.m` to accept `"Vv@:@@@@@?"` and `"Vv@:@@@@@"`, added negative/positive host self-tests for `oneway void`, and rebuilt universal `arm64/arm64e` `device/roothidehooks/l8roothidehooks.dylib`.
   - Confirmed the remaining 11 shims have compatible `24B156` symbols, signatures, and binary struct sizes (including `LACDTORatchetSEPStateParser` `0x14b` / 331-byte buffer in `LocalAuthenticationCore`). Also documented that `24B156` `CoreServices` removed `-[_LSDOpenClient openURL:options:completionHandler:]` (superseded by `openURL:fileHandle:options:completionHandler:`, already hooked; `l8roothidehooks` safely treats `method == NULL` as a no-op).

---

## 2. SEP Root Cause: `AppleSEPKeyStore` `sel 35` & `handle == -3`

### 2.1 Userland Evidence (`24B156` + Live Logs)

- Live logs (`sb-startup.txt`) record `SpringBoard(BiomeFoundation)`, `chronod(BiomeFoundation)`, and `duetexpertd(BiomeFoundation)` hitting:
  - `"AppleSEPKeyStore":7832:<pid>: unexpected session uid: -1 requested by: <proc> (<pid>)`
  - `"AppleSEPKeyStore":12674:<pid>: operation failed (sel: 35 ret: e00002c2)`
  - `aks_get_extended_device_state failed with error: -536870206` (`0xe00002c2` = `kIOReturnBadArgument`)
- Disassembly of `24B156` `BiomeFoundation`:
  - Call sites at `0x1bbb48c10`, `0x1bbb513c0`, `0x1bbb7215c`, and `0x1bbb721b0` load `mov w0, #-0x3` (`handle == -3`, `session_keybag_handle`) and call `_aks_get_extended_device_state`, logging `"aks_get_extended_device_state failed with error: %d"` (`0x1bbb78400`).
- Disassembly of `24B156` `securityd`:
  - `0x1000c6210`: `mov w0, #-0x3; bl _aks_get_device_state` (`sel 17`, logging `"octagon-health: aks_get_device_state failed with: %d"` at `0x1000c625c`).
  - `0x100197948`: `mov w0, #-0x6; bl _aks_get_lock_state` (uses `-6` sentinel, distinct from `-3`).
- Disassembly of `24B156` `keybagd`:
  - `keybagd_getDeviceLockState` (`0x100015ec8`) and `keybagd_getDeviceExtendedState` (`0x100015f8c`) translate `uid == -1` to handle `0` and positive UIDs to `-uid` (`<= -10`, already intercepted).
  - `0x1000201f4` calls `aks_get_extended_device_state(-3)` followed immediately at `0x100020208` by `aks_memento_get_state(-3)` (left unintercepted; fails cleanly to slot recovery skip).

### 2.2 Kernel Disassembly (`22H390` `AppleSEPKeyStore`)

- Selector 35 handler (`0x2358f30` -> `0x235ac58` when `scalarInputCount == 1`) calls handle normalizer `0x2355984` at `0x235ac7c` and aborts with `e00002c2` if `0x2355984` returns nonzero.
- Handle normalizer `0x2355984`:
  - `0x23559c4`: `bl 0x2355b80` (handles `0` ephemeral-persona case; non-zero handles fall through)
  - `0x23559c8`: `cmn w0, #6; b.eq 0x2355a50` — checks selector bitmask `0x8_0002_0080` (`{7, 17, 35}`) and forwards `-6` verbatim.
  - `0x23559d4`: `cmn w0, #3; b.eq 0x2355a20` -> `b 0x2355d0c` — **only `handle == -3` enters `0x2355d0c`**.
  - `0x23559dc`: `cmn w22, #2; b.ne 0x2355a88` — checks selector bitmask `0x8_0002_0080` (`{7, 17, 35}`) and forwards `-2` verbatim.
- Session-UID helper `0x2355d0c`:
  - `0x2355d44`: `bl 0x2348208` (`current_persona_get()`).
  - `0x2355d4c..0x2355d5c`: checks `10 <= uid <= 0x7ffffffe`.
  - When valid: stores `-uid` (`neg w8, w19; str w8, [x20]`). Under `/chosen/ephemeral-storage=1`, hardware SEPOS still lacks `-501` and fails (`0xe00002f0`).
  - When absent (`uid == -1`): `0x2355df4` (`mov w8, #0x1e98` = `7832`) logs `"AppleSEPKeyStore":7832:<pid>: unexpected session uid: -1 requested by: ...` and returns `0xe00002c2`.

### 2.3 `KernelHybridAKSPassthroughResolver` Update

- File: `Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift`
- Tests: `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridAKSPassthroughResolverTests.swift`
- Change: inserted `CMN X10, #3` (`0xB100_0D5F`) + `B.EQ` (`sel17CheckOut` / `sel7Out`) immediately after the canonical `SXTW` 32-bit sign-extension guard in both `sel17_35` (`[18..19]`, targeting `sel17CheckOutIndex = 22`) and `sel7` (`[49..50]`, targeting `sel7OutIndex = 53`).
- Sizing & cave placement on `22H390`:
  - `codeWordCount`: `61 -> 65`; total shim size `91 -> 95` words (`65` code + `30` DER); total `KernelHybridAKSPassthroughResolver` records `92 -> 96`.
  - `resolvePaddingCave` places the shim at `0xe45e84..0xe46000` inside `com.apple.kernel __TEXT_EXEC` (`0xe45840..0xe46000`, 496 words; `KernelValeriaResolver` uses `0xe45840..0xe45878`).
  - Displaced prologue at `externalMethod+4` (`0x235f988`) branches to `0xe45e84`; passthrough tail (`[63..64]` at `0xe45f80..0xe45f84`) executes displaced `SUB SP, SP, #0x190` and returns to `0x235f98c`.
- Preserved invariants:
  - Non-hybrid `boot-sep`: unchanged (`274` records on `22H390`).
  - Handles `-9..-4` (including `-6`), `-2`, `-1`, positive `l8sepbag` handles (`> 0`), non-canonical 64-bit inputs (e.g. `0x0000_0000_FFFF_FFFD`), and all selectors outside `{7, 17, 35}` still pass through untouched to SEPOS.

---

## 3. 24B156 12-Shim ABI Audit

Verified against `24B156` DSC (`/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e`) and `24B156` rootfs DMG (`/private/tmp/liter8-mnt-24`):

| Shim | Target(s) / Symbols Checked on `24B156` | Finding | Action |
| --- | --- | --- | --- |
| `device/roothidehooks/l8roothidehooks.m` | `FBSystemService` (`FrontBoard`), `FBSApplicationLibrary` & `FBSApplicationInfo` (`FrontBoardServices`), `XBSnapshotContainerIdentity` (`SplashBoard`), `BSServiceConnection` & `BSProcessHandle` (`BoardServices`/`BaseBoard`), `_LSURLOverride`, `_LSCanOpenURLManager`, `_LSDOpenClient`, `_LSDClient`, `LSApplicationWorkspace`, `LSApplicationProxy`, `LSBundleProxy` (`CoreServices`) | **`FBSystemService openApplication:withOptions:originator:requestID:completion:`** changed to `- (oneway void)...` (`Vv@:@@@@@?`), rejected in live `SpringBoard` log (`svc=0`). Note `_LSDOpenClient openURL:options:completionHandler:` was removed in `24B156` (`openURL:fileHandle:options:completionHandler:` remains) and fails closed cleanly (`method == NULL`). All 8 remaining hooks & dynamic helpers match. | **Fixed** (`kOpenAppEncs` adds `"Vv@:@@@@@?"`, `"Vv@:@@@@@"`), added host tests, rebuilt `l8roothidehooks.dylib`. |
| `device/sepctkd/l8ctkd.m` | `CryptoTokenKit`: `+[TKLocalSEPKey keybagHandleForceSystemSession:]`; `AppleKeyStore`: `_aks_load_bag`, `_aks_create_bag`, `_aks_unlock_bag` | Selector is `+ (int)keybagHandleForceSystemSession:(_Bool)session` (`i@:B`, 3 args); AKS C functions & signatures match `24B156`. | No change needed. |
| `device/realactfix/l8act.m` | `mobileactivationd`: `-[DeviceType should_hactivate]` | Property `TB,R,N,V_should_hactivate` (`B16@0:8`, 2 args) matches `l8act_method_matches`. | No change needed. |
| `device/keychainprobe/l8keychain.m` | `AppleKeyStore`: `_aks_wrap_key`, `_aks_unwrap_key`; `securityd`: `ks_crypt` (`0x10000d564..0x10000d584`) | Identical 7-arg / 6-arg ABI, `dest_len` in-out semantics, and `0xe00002e2` translation; actively wrapping/unwrapping in live boot log. | No change needed. |
| `device/icloudfix/l8icloud.m` | `AccountsDaemon`: `+[ACDKeychainManager _setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:]`, `_SecItemAdd`/`_SecItemUpdate` | Exact 11-arg `+ (void)` selector with `_Bool` args 7 & 8 (`B`) and `id *` (`^@`) arg 10; `AccountsDaemon` imports `SecItemAdd`/`SecItemUpdate`. | No change needed. |
| `device/cdpfix/l8cdp.m` | `CoreCDP`: `CDPContext` (`_ignoreLockAssertErrors`, `set_ignoreLockAssertErrors:`, `encodeWithCoder:`); `AppleAccount`: `AASignInFlowController` (`ignoreLockAssertErrors`) | All 4 selectors and BOOL/object encodings match `24B156`. | No change needed. |
| `device/coreauthfix/l8coreauth.m` | `LocalAuthenticationCore`: `LACDTORatchetSEPStateParser` (`ratchetStateFromState:`, `watchdogPackFromState:`, `gracePeriodStateFromState:`, `timerConfigurationFromState:`) | All 4 `(id)...@(id)` 3-arg selectors present; `-[LACDTORatchetSEPStateParser _statusFromRatchetState:]` (`0x20846a21c`) reads through offset `0x100 + 0x3b + 0x10 = 0x14b` (`331` bytes), matching `kRatchetStateBytes = 0x14b`. | No change needed. |
| `device/pairingfix/l8pair.c`, `l8pair_auth.m` | `lockdownd` (`_SecItemAdd`/`CopyMatching`/`Delete`, `_kSecUseSystemKeychain`, policy `0x404`); `LocalAuthentication`: `-[LAContext evaluatePolicy:options:reply:]`; `coreauthd`/`LAC`: `LocationBasedTrustComputer` | Policy `0x404` (`1028`, `LACPolicyLocationBasedTrustComputer`) verified at `lockdownd` `0x10001a284`; `evaluatePolicy:(long long) options:(id) reply:(id /* block */)` matches. | No change needed. |
| `device/remotexpcfix/l8remotepairing.c` | `remotepairingdeviced` & `MobileKeyBag`: `_MKBGetDeviceLockState`, `_MKBDeviceFormattedForContentProtection`, `_MKBDeviceUnlockedSinceBoot`, `_SecItem*`, `_kSecUseSystemKeychain` | Exact imports and preference/item strings (`com.apple.remotepairing.`, `com.apple.RemotePairing`, `Remote Pairing Identity`, `Remote Pairing Paired Peer`) retained. | No change needed. |
| `device/fdrfix/l8fdr.c`, `l8ari.cpp`, `l8radio.m` | `libFDR.dylib` (`AMFDRSealingMapRegisterCustomQueryProvider`, `AMFDRIsNonDefaultDemotionState` MG keys), `libARI.dylib` (`_ZN3Ari9LogConfigE...`), `Preferences`/`AppSupport` (`RadiosPreferences`) | Exact exports, mangled C++ signature, 3 MG keys, and `Preferences -> AppSupport` linkage verified. | No change needed. |
| `device/wififix/l8wifi.c` | `wifid` & `CoreWiFi.framework`: `_SecItemCopyMatching`/`Add`/`Update`/`Delete`, `_kSecUseSystemKeychain` | Both `wifid` and `CoreWiFi` (`_CWFSecItemQueryPassword` -> `_SecItemCopyMatching`) match `24B156`. | No change needed. |
| `device/launchdhook/systemhook_icon.c` | `24B156` `/System/Library/CoreServices/iconservicesagent` entitlements | Retains read-write `/private/var/tmp/` exception covering `/private/var/tmp/sbext.token` and `sbext.iconservicesagent.result`. | No change needed. |

---

## 4. Verification Summary

### Observed Passes (Host & Exact `22H390` Firmware)
- **`device/roothidehooks/build.sh`** (`exit=0`): 35/35 host self-test assertions passed (including negative `"v@:@@@@@?"` rejection of `oneway` mock, `"Vv@:@@@@@?"` swap, blacklisted hiding, Safari passthrough, marker kill-switch).
  - Artifact: `device/roothidehooks/l8roothidehooks.dylib` (`238240` bytes)
  - `lipo -info`: `arm64 arm64e`
  - `codesign -dvv`: `Identifier=com.liter8.l8roothidehooks`, `flags=0x2(adhoc)`, `codesign -v` clean, 0 entitlements, 0 `__interpose`, 0 `dynamic_lookup`, 0 forbidden UI/FrontBoard/CoreServices links.
  - SHA-256: `c38dcf67f2064746cdd2f608dfe96b426b7355dfcaa8d5d960ab9c5b31d7a567`
- **`swift test --filter 'KernelHybridAKSPassthroughResolverTests|KernelAKSResolverTests|KernelBootWithSEPResolverTests|KernelBootPlanTests'`** (`exit=0`):
  - `KernelHybridAKSPassthroughResolverTests`: 6/6 passed (0 failures, 0 skipped; emulates `handle == -3`, `-10`, `-501`, `Int32.min`, `0` interception and `-9`, `-6`, `-4`, `-2`, `-1`, `1`, `Int32.max`, non-canonical 64-bit passthrough; Capstone validates 65 words).
  - `KernelBootWithSEPResolverTests`: 3 passed, 2 skipped (private beta-4 & 24B119 fixtures absent).
- **`make test`** (`exit=0`): XCTest `375 tests, 70 skipped, 0 failures`; Swift Testing `51 tests in 10 suites` + `4 tests in 1 suite`, `0 failures`.
- **`make release`** (`exit=0`) & exact `22H390` kernel verification:
  - `liter8 resolve kernel boot-sep <22H390_kc>` -> `exit=0`, `274` records (`boot-sep` unchanged).
  - `liter8 apply kernel boot-hybrid-sep <22H390_kc> <out> --records-out <json>` -> `exit=0`, `362` unique-offset records (`96` from `hybrid-aks-passthrough` at `0xe45e84..0xe46000` + `0x235f988`); Capstone inspection confirms valid instructions and branch targets.
  - `liter8 resolve/apply kernel hybrid-aks-passthrough` on already-patched `/tmp/kc22_aks_only.bin` -> `exit=0`, identical `96` records (`diff` empty, re-applied output byte-for-byte identical).

### Skips / Coordination Notes / Unverified on Hardware
- `ReleaseFixtureTests.swift:607` (`test22H390BootHybridSEPComposesAndAppliesAllRecords`, not owned by Track C) was not run under `make test-full` because it still asserts the pre-Track-A/pre-Track-C count (`337`); current `boot-hybrid-sep` emits `362` records (`337 + 21` IOMFB + `4` AKS `-3`).
- `device/payload-roothide/l8roothidehooks.dylib` deployment copy (if applicable) and on-device `boot-hybrid-sep` execution (`SpringBoard` `svc=1`, `BiomeFoundation` `sel 35` returning success instead of `e00002c2`) are **unverified on live hardware** pending Track E integration and hardware reboot.
