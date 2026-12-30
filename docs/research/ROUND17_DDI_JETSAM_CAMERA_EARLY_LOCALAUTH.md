# Round 17: `D431` jetsam product type, rear camera switch timing, and early-boot domestic passcode

- **Date:** 2026-12-30
- **Device:** `iPhone11,6` (`d331pap`), `24B156` userland on `22H390` kernel (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), RootHide, `--with-sep`, `boot-hybrid-sep` (`Kernelcache.im4p` `c7201323…`).
- **Base commit:** `d9b4ed9`
- **Evidence labels:** `[HW]` live device run, `[LOG]` device log / `launchctl` / `idevicesyslog` inspection, `[STATIC]` binary / disassembly comparison, `[HOST]` host unit/build tests.
- **Scope:** No ECIDs, nonces, serials, TSS tickets, Wi-Fi identifiers/credentials, Apple binaries, or raw captures are recorded here.

## Summary

Three items were investigated and resolved on `iPhone11,6` (`d331pap`):

1. **Jetsam product type (`"iPhone12,5"` -> `"D431"`):** `24B156` `/sbin/launchd` formats `/System/Library/LaunchDaemons/com.apple.jetsamproperties.%s%s.plist` directly from `hw.jetsam_properties_product_type` without a product-to-board lookup table. Returning `"iPhone12,5"` matched no file on disk, leaving all eight jetsam categories uninitialized and triggering the stored-DDI `SIGABRT` (`"jetsam property category (Daemon) is not initialized"`). Updating `lhook.c` and `l8hybrid27.c` to synthesize `"D431"` loads `com.apple.jetsamproperties.D431.plist` cleanly on hardware (`[HW]`/`[LOG]`).
2. **Slow rear camera switching (`1x <-> 2x`):** Live `idevicesyslog` traces showed that only **Switch 1** took `459 ms` (stock `BWBravoStreamSelector` slave-rate elevation from `3` to `7` fps before flipping master); Switches `2..6` all completed within `< 1 ms`. No workaround override was added.
3. **Early-boot domestic passcode bypass:** `lhook.c` now allows strictly scoped, fail-closed early-boot `dlopen` of `<jbroot>/usr/lib/TweakInject/l8localauth.dylib` directly inside `SpringBoard`, `LocalAuthenticationUIService`, and `coreauthd` (including via `xpcproxy`) before `.lhook_enabled` matches the current boot session. Verified on hardware while `.lhook_enabled` was still stale (`[HW]`).

## 1. Jetsam product type fix (`"iPhone12,5"` -> `"D431"`)

### Root cause (`[STATIC]` / `[LOG]`)

- Earlier research (`docs/research/2026-12-19-hybrid27-round7-performance.md`) assumed synthesizing `"iPhone12,5"` loaded `com.apple.jetsamproperties.D431.plist`. Live `launchctl print` disproved that: `mobileassetd`, `assetsubscriptiond`, `cameracaptured`, and `audiomxd` all ran at `jetsam priority = 30` with `(unlimited)` memory limits.
- In `24B156` `/sbin/launchd`, `hw.jetsam_properties_product_type` feeds `"/System/Library/LaunchDaemons/com.apple.jetsamproperties.%s%s.plist"` directly (no machine-identifier table). Only board names (`D321`, `D331`, `D331p`, `D421`, `D431`) exist on disk, so `"iPhone12,5"` failed to open and left category initialization bit `0x4` clear across all eight categories.
- When `cryptexd` later sent `load-jetsam-properties` for `/System/Developer`, `launchd` parsed `com.apple.jetsamproperties.DDI.plist` (valid `Version4` plist containing all 12 categories), checked bit `0x4`, and aborted with `"jetsam property category (Daemon) is not initialized"`.
- `com.apple.jetsamproperties.D431.plist` contains all 12 `Version4` categories matching `DDI.plist`.

### Changes

- `device/launchdhook/lhook.c`: `my_sysctlbyname` serves `"D431"` for `hw.jetsam_properties_product_type`.
- `device/hybrid27fix/l8hybrid27.c` (`L8HYBRID27_DEFAULT_PRODUCT`), `device/hybrid27fix/README.md`, `Tests/l8hybrid27-tests.py`, and `Tests/lhook-session-tests.py`: updated default token and assertions from `"iPhone12,5"` to `"D431"`.

### Live verification (`[HW]` / `[LOG]`)

| Service | Before (`iPhone12,5`) | After (`D431`) |
| --- | --- | --- |
| `com.apple.mobileassetd` | prio `30`, `(unlimited)` | prio `140`, active soft `80 MB`, inactive hard `30 MB`, `OSLogRateLimit => 64` |
| `com.apple.assetsubscriptiond` | prio `30`, `(unlimited)` | prio `40`, active soft `10 MB`, inactive hard `8 MB`, `OSLogRateLimit => 64` |
| `com.apple.cameracaptured` | prio `30`, `(unlimited)` | prio `140`, active soft `1900 MB`, inactive hard `50 MB`, `OSLogRateLimit => 64` |
| `com.apple.audiomxd` | prio `30`, `(unlimited)` | prio `140`, active soft `200 MB`, inactive hard `65 MB`, `OSLogRateLimit => 64` |
| `com.apple.SpringBoard` | prio `160`, `(unlimited)` | prio `160`, active soft `500 MB`, inactive soft `500 MB`, `OSLogRateLimit => 64` |
| `com.apple.wifid` | — | prio `140`, active soft `21 MB`, inactive hard `15 MB` |

`h27-spawn.log` recorded all 40 heartbeats (`hb #0..#39`) with `0` `ABORT`/`SIGNAL` lines. Wi-Fi auto-joined (`en0` active, `192.168.1.10`), and no new daemon crash reports appeared (only `ResetCounter-2026-12-30-004214.ips` from the forced DFU restart).

### Pending verification

- **Stored DDI reboot test (not yet run):** `codex.system/cryptex/` remained empty during this verification boot. Re-testing with the captured stored DDI (`ddi-bak-20261229233924`) restored is still required to prove `com.apple.jetsamproperties.DDI.plist` loads cleanly without a PID 1 abort. Watch for any unexpected jetsam pressure on 4 GB `iPhone11,6` now that `D431.plist` memory limits are actually enforced.

## 2. Rear camera `1x <-> 2x` switch timing (`[LOG]` / `[STATIC]`, no code change)

Filtered `idevicesyslog` (`6,803` lines) during operator `1x -> 2x -> 1x -> 2x -> 1x` switches matched the operator's observation that only the **first** switch felt slow:

- **Switch 1 (`1x -> 2x`, `348.511 -> 348.970`):** `459 ms` total. `BWBravoStreamSelector` elevated `BackTelephoto` from its nominal slave rate before recommending `PortTypeBackTelephoto` (`348.769`, `+258 ms`), then `BWFigVideoCaptureSynchronizedStreamsGroup setMasterStream:allStreams:` switched master to `BackTelephoto` (`348.970`, `+201 ms`).
- **Switches 2–6 (`356.221`, `365.796`, `372.073`, `377.709`, `382.003`):** each recommendation and `setMasterStream` call shared the same millisecond timestamp (`< 1 ms`).
- **Diagnostics observed (non-blocking / unrelated to switch latency):**
  - `10` hits of non-bailing diagnostic assert `! __CGPointEqualToPoint( widerOpticalCenterOffset, CGPointZero )` (`BWMultiStreamCameraSourceNode.m:15030`, falls through).
  - Both `22H390` `D331p` and `24B156` `D431` `AVCaptureSession.plist` share `NominalSlaveFrameRate: 3` and `ElevatedSlaveFrameRate: 7`; no override was introduced.
  - Unrelated startup/still-image gaps noted for future work: `1` hit missing `/System/Library/VideoProcessors/UB.bundle`, `2` hits `BWE5InferenceProvider` `espressoErr == 0` (`BWE5InferenceProvider.m:488`), and `2` hits `AutoFocusPositionSensorOffsetEstimatorInfo` `-12783`.

## 3. Early-boot domestic passcode loading (`lhook.c`)

### Changes

- `device/launchdhook/lhook.c`:
  - Added `lhook_early_localauth_prog_kind()`, `lhook_early_localauth_target_kind()`, and `lhook_passcode_db_valid_at()` (mirrors `l8_passcode_store.c`: `O_NOFOLLOW`, regular file, no group/other write, uid `501` or `0` on device, exact `96` bytes, magic `L8PC`, version `1`, `passcode_type <= 3`, `pin_length <= 256`, `iterations == 100000`, `lockout_until_epoch >= 0`), plus `lhook_early_localauth_enabled()`.
  - Strictly scoped to `SpringBoard`, `LocalAuthenticationUIService`, `coreauthd`, and `xpcproxy` for `com.apple.CoreAuthentication.daemon` (disallows legacy DB fallback) or `com.apple.LocalAuthenticationUIService` (allows legacy DB fallback).
  - Requires valid jbroot, trusted `.lhook_autoenable` and `.liter8-localauth`, absent `.safe_mode`, trusted `usr/lib/TweakInject/l8localauth.dylib`, valid 96-byte DB, `!disable_tweaks`, and `!target_denied`.
  - When `early_localauth == 1` and `inject == 0`, `make_child_env_with_facts()` inserts only System-volume `kSelf` (plus `kHybrid27` if armed), sets `__LHOOK_ROOT`, and mints `READ`, `EXEC`, and (RootHide) `DATA_RW` grants — without setting `LITER8_BOOT_SESSION`, loading `TweakLoader`/ElleKit, or applying `lhook_jetsam`.
  - `liter8_load_tweaks()` validates target/deny before checking `session_active_at()`; when the session is not yet active and early localauth is enabled, it consumes `GRANT_EXEC_IDX` and calls `dlopen(localauth_dylib, RTLD_NOW | RTLD_GLOBAL)` directly.
- `Tests/lhook-session-tests.py`: added `test_early_localauth_loading()` covering positive/negative gates, legacy DB scoping, `xpcproxy`, exclusion of unrelated processes, and mock `dlopen` constructor execution.

### Host tests and SSHRD deployment (`[HOST]` / `[HW]`)

- Host tests (all exit `0`): `device/hybrid27fix/build.sh --host-test-only`, `Tests/l8hybrid27-tests.py`, `Tests/lhook-session-tests.py`, `Tests/lhook-roothide-tests.py` (including universal iPhoneOS SDK `arm64`/`arm64e` build checks).
- Built and deployed over SSHRD with backups (`/mnt2/root/Library/Liter8/r17-sshrd-bak/`), byte-for-byte staging and final readback verification, and clean unmount (`UMOUNT_RC=0`):
  - `/mnt1/usr/lib/lhook` (`304,992` B, SHA-256 `3a5928ca2cc4be163d82ce31df38087ce189d270101fa9459633007198b1b315`)
  - `/mnt1/usr/lib/l8hybrid27.dylib` (`168,816` B, SHA-256 `0855964819319ce7601d12f4e2a79cea320451cb310e3aaf3ce6e48c67d361cb`)
- Verified live pre-unlock files in RootHide: `.lhook_autoenable`, `.liter8-localauth`, `.safe_mode` absent, `l8localauth.dylib` (`430,464` B), and `com.liter8.passcode.db` (`96` B, `mobile:mobile`, `0600`) at the AppGroup target.

### Hardware verification (`[HW]`)

- During the first normal boot after deployment, `kern.bootsessionuuid` was `A245302C-3B30-4067-B249-84C2507209CD` while `.lhook_enabled` still held the prior boot's `A94E19EA-1C77-43BA-97EE-B24D38522497`, and `SpringBoard` (pid `40`) and `coreauthd` (pid `133`) were still the original early-boot spawns.
- Unlocking in that pre-session state immediately showed the domestic passcode prompt and authenticated cleanly (operator-confirmed).
- Post-unlock, `l8boot` updated `.lhook_enabled` to `A245302C-3B30-4067-B249-84C2507209CD` and restarted `SpringBoard` (`4431`) and `coreauthd` (`4440`) with no new daemon crash reports.
- **8h 45m soak & `--with-sep` / iCloud check (`2026-12-30 09:26 +07`):**
  - Core daemons under enforced `D431.plist` limits (`wifid`, `cameracaptured`, `backboardd`, `audiomxd`, `SpringBoard`, `mobileassetd`, `identityservicesd`, `securityd`, `apsd`) stayed alive `8h 20m–8h 45m` (`load 1.54 / 1.60 / 1.63`), with only routine overnight `knowledgeconstructiond.cpu_resource` (`04:15`) and `logd.cpu_resource` (`04:48`).
  - `AppleSEPManager` reports `sep-booted = Yes`, `HasXART = Yes` (checked via `ioreg` only; `seputil` not run). Armed `<jbroot>/.liter8-sep-ctkd` and `<jbroot>/.liter8-icloud` (`root:wheel`, `0644`, keeping `.pre-provision` untouched) and restarted `akd` (`5203`), `accountsd` (`5205`), `cdpd` (`5207`), `ctkd` (`5209`), `cloudd` (`5231`), and `Preferences` (`5228`); all stayed running `~6h` with `0` crashes (`Accounts3.sqlite-wal` updated `06:41`, metadata only). Existing iCloud session remained signed in; fresh sign-out -> sign-in, Octagon circle join, APNs push delivery, and shim constructor log lines remain unverified.

## Known gaps / unverified

- Restoring `ddi-bak-20261229233924` into `codex.system/cryptex/` and rebooting to verify `com.apple.jetsamproperties.DDI.plist` loads without PID 1 abort.
- Repeat boots and media/camera regressions under enforced `D431.plist` limits on `iPhone11,6`.
- Fresh iCloud sign-out -> sign-in, Octagon circle join, and APNs push delivery on hybrid `24B156`/`22H390` with `.liter8-sep-ctkd` and `.liter8-icloud` armed.
- Host negative test coverage for RootHide `DATA_RW` minting and `xpcproxy` `g_saved_tokens` reuse in `test_early_localauth_loading()` (not yet added).
