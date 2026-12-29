# Round 16: Wi-Fi auto-join fixed via `AppleT8020PPM` selector-12 bridge (plus DDI Jetsam boot abort)

- **Date:** 2026-12-29
- **Device:** `iPhone11,6` (`d331pap`), `24B156` userland on `22H390` kernel (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), RootHide, `--with-sep`.
- **Base commit:** `3b10f1b`
- **Evidence labels:** `[HW]` live device run, `[LOG]` device log/plist inspection, `[STATIC]` binary/disassembly comparison, `[EMU]` offline ARM64 emulation.
- **Scope:** No ECIDs, nonces, serials, TSS tickets, Wi-Fi SSIDs/BSSIDs/passwords/MACs, or raw dumps are recorded here.

## Summary

Wi-Fi failed to auto-join after boot or unlock on the hybrid `24B156`/`22H390` boot because `wifid`'s `WiFiBatteryManager` falls back to `libPPM` (since `[CPMSAgent isCPMSSupported]` is `NO` on `d331pap`), and `24B156` `libPPM.dylib`'s `admissionCheckOfValuePPM:clientNumber:level:result:` (`ApplePPMUserClient` selector `12`) drifted from `22H390` `AppleT8020PPM`'s dispatch shape.

`KernelHybridPPMResolver` (`kernel-hybrid-ppm`, 76 records; `boot-hybrid-sep` 2,320 -> **2,396**) translates only legacy `libPPM` selector-12 calls (`scalarIn[0] == 0`) to `22H390`'s genuine `sMethods[12]` wrapper (`0xfffffff00955bf78`), preserving real `AppleT8020PPM` admission policy without fabricating power budgets. On the first clean boot of `Kernelcache.im4p` `c7201323…` (without opening Settings), `en0` auto-joined within ~21 seconds of `bootx` (`WiFiNetworkIsAutoJoined=True`, `lastAutoJoined=2026-12-29 16:44:17 UTC`).

During boot testing we also hit and isolated a **separate** PID 1 `launchd` abort caused by `CoreDeviceService` re-storing `com.apple.MobileAsset.DDI` (`27.1.266.1`) on Data at `22:31:41`.

## 1. Root cause (`[STATIC]` / `[LOG]`)

- `com.apple.wifi.plist` had auto-join enabled (`UserAutoJoinState=True`, `mStageAutoJoin=True`, `optimizedAutoJoin=True`, `JoinMode='Preferred'`, `DisableWiFiAutoJoinUntilFirstUserJoin=False` across all 86 networks). Prior to this fix, the latest `lastAutoJoined` was `2026-12-18 03:09:10 UTC` (before hybrid `24B156`).
- `Persist/*.tracev3` logged `-[WiFiBatteryManager isPowerResourceAvailable:]: ... unavailable for type AutoJoin. claimed 0`, `autoJoinNotAllowedReason=24 Desc=PowerResource`, and `admissionCheck failed`.
- Comparing `22H390` `AppleT8020PPM` (`0xcaf2e0`, 41 entries `0..40`) against `24B156` `AppleT8030PPM` (`0xf3dea0`, 56 entries `0..55`):
  - Every selector used by `24B156` `libPPM.dylib` besides selector `12` (`0xa`, `0xd`, `0xe`, `0xf`, `0x11`, `0x17`) still matches `22H390`.
  - Only **selector `12`** (`admissionCheckOfValuePPM`) drifted in `libPPM24`:
    - `22H390`: `si=2, stri=0, so=1, stro=0` (`{clientId, level} -> {granted}`).
    - `24B156`: `si=1, stri=0x11, so=0, stro=0x11` (`scalarIn[0] == 0` selects legacy `libPPM` mode; `inBuf[0]` = `u8 clientId`, `inBuf[1..2]` = `0`, `*(u32*)(inBuf+3)` = `level`; `*(u32*)(outBuf+3)` = `granted`).
    - In `24B156` (`0xfffffff009392c5c..0xfffffff009392c68`), `scalarIn[0] != 0` sets `isCPMS = true` (`inBuf[1]` = timescale count `1..3`). `libPPM24` leaves `inBuf[1..2]` as `0`, so a bridge must accept `inBuf[1] == 0` in legacy mode and reject `scalarIn[0] != 0`.
- Other drifted `24B156` selectors not used by `libPPM24` (deliberately out of scope):
  - `sel 15`: `(2, 0, 0, 0)` -> `(0, 0, 0, 0)`
  - `sel 29`: `(1, 0, 0, 1552)` -> `(1, 0, 0, 1600)`
  - `sel 30`: `(0, 0, 0, 7104)` -> `(0, 0, 0, 9984)`
  - `sel 34`: `(0, 0, 0, 264)` -> `(0, 0, 0, 312)`
  - `sel 35`: `(0, 488, 0, 0)` -> `(0, 648, 0, 0)`
  - `sel 40`: `(0, 64, 0, 0)` -> `(0, 72, 0, 0)`
  - Extra `24B156` selectors: `41..55` (15 entries).

## 2. Production resolver (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridPPMResolver.swift`)

- **Plan wiring:** `KernelBootHybridSEPResolver` (`boot-hybrid-sep`), immediately after `KernelHybridFairPlayAOCPQueryResolver` (`2,320 + 76 = 2,396` records, 2,396 unique offsets).
- **Hook site:** `ApplePPMUserClient::externalMethod` at `mov w8, #0x18` (`0x2558e30` / `0xfffffff00955ce30`), leaving PAC-signed `sMethods[12]` (`0xfffffff007cb3400`) untouched. Anchor matches `cmp w1, #0x28; b.ls; add; b epilogue; cbz x2; [hook]; umull; adrp x9; add x9; add x3; cmp x4, #0; csel`, verifies the signed `retab` epilogue, decodes `sMethods[12]` relative to root `__TEXT` (`0xfffffff007004000`), and verifies exact counts `(2, 0, 1, 0)` plus `pacibsp` and the four argument loads in `0xfffffff00955bf78`.
- **Cave placement:** 75-word shim in `com.apple.kernel.__TEXT_EXEC,__text` zero padding (`0xe4a898..0xe4a9c4`; `headSlackWords = 1856`, `maxTotalWords = 96`, `tailReserveWords = 1402`, between `KernelHybridWorkloopFlagResolver` and `KernelHybridIOSurfaceResolver`).
- **Behavior:**
  - Non-`12` selectors, non-`(1, 0x11, 0, 0x11)` shapes, non-null descriptors, or null inline buffer pointers replay `mov w8, #0x18` and resume `0xfffffff00955ce34` untouched.
  - `scalarIn[0] != 0` returns `kIOReturnUnsupported` (`0xe00002c7`).
  - `inBuf[0] > 0x13` returns `kIOReturnBadArgument` (`0xe00002c2`).
  - Matching calls build a zeroed `0x80`-byte stack `IOExternalMethodArguments` (`sIn = {clientId, level}`, `sOut = {0}`), resolve `target = x4 ?: x0`, call genuine `22H390` `sMethods[12]` (`0xfffffff00955bf78`), and only on `kIOReturnSuccess` copy all 17 bytes `structIn -> structOut` (alias-safe) and write `(uint32_t)sOut[0]` at `+3`. Returns via `externalMethod`'s signed epilogue (`0xfffffff00955ceb8`).

## 3. Separate boot-abort finding: stored `com.apple.MobileAsset.DDI` (`[HW]` / `[LOG]`)

Both the first `r16` boot (`23:17`, black screen) and the `r15` recovery boot (`23:24`, frozen on verbose `ApplePearlUserClient::extPerform` output with dead side buttons and 0 USB events) stopped before finishing boot. SSHRD read-only inspection of `/mnt2` showed:

- At `22:31:41` (6 minutes after the clean `22:25` `r15` boot), `mobile_storage_proxy[4538]` spawned and `cryptexd[225]` stored `com.apple.MobileAsset.DDI` (`27.1.266.1`, `gdmg` 16,420,352 B, mtime `Dec 29 15:31 UTC = 22:31 +0700`) under `/mnt2/db/com.apple.security.cryptexd/codex.system/cryptex/com.apple.MobileAsset.DDI`. `launchd.log.2` ended at:
  - `load mounted jetsam properties initiated by cryptexd[225]: /System/Developer`
  - `Loading DDI overlay plist from: /System/Developer/Library/JetsamProperties/com.apple.jetsamproperties.DDI.plist`
- On the `23:24` `r15` boot, `h27-spawn.log` captured PID 1 `launchd` aborting right after `cryptexd[212]` spawned:
  - `[lhook-h27] ABORT ns=7 code=1 flags=0 reason=jetsam property category (Daemon) is not initialized`
  - `[lhook-h27] SIGNAL sig=6 code=0 addr=0x25939af44`
- On the Mac, `CoreDeviceService` and two `DeviceFS` extensions were active (started 8:01 AM).
- Moving `com.apple.MobileAsset.DDI` to `/mnt2/root/Library/Liter8/ddi-bak-20261229233924/` in SSHRD (matching `finalize.sh --clear-stale-ddi`, `UMOUNT_RC=0`) immediately restored clean booting of `r16`.
- **Not yet permanently fixed:** why `com.apple.jetsamproperties.DDI.plist` triggers `jetsam property category (Daemon) is not initialized` when `amfi-allows-trust-cache-load=1` lets `cryptexd` mount the stored DDI during early boot needs a dedicated follow-up (`ddi-bak-20261229233924` holds the captured image).

## 4. Verification

### Static, emulation, and host tests

- `swift build -c release --product liter8`: `BUILD_RC=0`.
- `swift test -c release` against `22H390/fixture-root` and `24B156/kc24.bin`:
  - `KernelHybridPPMResolverTests`: 2/2 passed (resolution, `GuardedPatchApplier` idempotency, re-resolution idempotency, tampered hook fail-closed on apply & resolve, dirty cave fail-closed, real `24B156` fail-closed).
  - `KernelHybridFairPlayAOCPQueryResolverTests`: 2/2; `KernelHybridFairPlayCreateResolverTests`: 1/1; `KernelHybridDeveloperModeResolverTests`: 1/1; `KernelHybridWakeGestureResolverTests`: 4/4; `Release22H390FixtureTests`: 5/5 (`TEST_RC=0`, 15/15 total).
  - `KernelHybridSkywalkSysctlsResolverTests`: 8 executed, 1 pre-existing skip, 0 failures (`SW_RC=0`).
- `liter8 apply kernel boot-hybrid-sep`: `APPLY_RC=0`, 2,396 records, 2,396 unique offsets, 265 changed bytes vs `kc-aocp.raw` (only `0xe4a898..0xe4a9c4` and `0x2558e30..0x2558e34`).
- `[EMU]` Capstone verified all 75 emitted words; `emu_lite.py` passed 17/17 cases (non-12 passthrough, `22H390` shape, `x4 == NULL` / `x4 != NULL`, `clientId = 0x13` boundary, CPMS rejection, `clientId = 0x14`, wrapper error leaving `structOut` untouched, descriptor/null guards, `structIn == structOut` aliasing, shape mismatches).
- `Kernelcache.im4p` repacked with `--preserve-compression` (`krnl`, `KernelManagement_host-463.100.7`, 18,963,625 B, SHA-256 `c72013238e68f43843cdea4f860b1eaca72b34a8d447ed85d415b313ea3959c0`; raw SHA-256 `1bded3bb6ac5d5816c5f7b5775e7946011eb387cb083a69d02a35efaca9cf730`), byte-for-byte round-trip verified (`ROUNDTRIP_OK`).

### Hardware boot (`[HW]` / `[LOG]`)

- Booted `work-d331pap-hybrid27/Ramdisk` (`c7201323…`) via `liter8 fw boot --board d331pap --fresh-ticket` (`BOOT_CLEAN_RC=0`) after clearing the stored DDI. Backups intact: `Ramdisk-r15-aocp-2320-bak` (`305e3a2f…`) and `Ramdisk-r15-2223-bak` (`4ae9e25d…`).
- USB enumerated (`idevice_id count: 1`), `h27-spawn.log` ran all 40 heartbeats `#0..#39` with **0** `ABORT`/`SIGNAL` lines, `codex.system/cryptex/` remained empty, and no new daemon crashes appeared (`ResetCounter-2026-12-29-234407.ips` reflects the prior forced reset from the DDI boot hang; `SpringBoard` performed one normal `legacy Clear the Board™` relaunch without a crash report).
- **Without opening Settings:**
  - `en0` came up automatically (`status: active`, IPv4 `192.168.1.10`, default route `192.168.1.1`, IPv6 active).
  - `com.apple.wifi.plist` updated (SSID/BSSID/MAC/password redacted): `lastAutoJoined='2026-12-29 16:44:17.668197'` (~21 s after `bootx`), `WiFiNetworkIsAutoJoined=True`.
  - `Persist/000000000000025c.tracev3` and `000000000000025d.tracev3`: `autoJoinNotAllowedReason` = **0**, `admissionCheck failed` = **0**.

## Known limits and unverified paths

- Repeat boots and wake/unlock Wi-Fi auto-join transitions were not yet tested beyond this initial clean boot.
- Music lossless, Camera 2×, Photos avatar, and other subsystems were not re-tested on `c7201323…` in this session.
- The early-boot `com.apple.MobileAsset.DDI` / `com.apple.jetsamproperties.DDI.plist` PID 1 abort was subsequently root-caused in Round 17 (`3bdc1f9`) to `"iPhone12,5"` failing to open a jetsam plist; `"D431"` is now live-verified on `launchctl print`, while the reboot test with `ddi-bak-20261229233924` restored remains pending. See [ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH](ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH.md).
