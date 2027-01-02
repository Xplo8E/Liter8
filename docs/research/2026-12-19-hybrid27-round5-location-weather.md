# Hybrid27 Round 5: Location Services & Weather Diagnostics (`24B156` Userland on `22H390` Kernel, `iPhone11,6` / `d331pap`)

Date: 2026-12-19
Track: 6 (`location-weather`)
Kernelcache baseline: `22H390` `kernelcache.release.iPhone11,2_4_6` (`58,114,048` B; booted `964`-record `boot-hybrid-sep`)
Userland baseline: `24B156` (`cryptex-sys` / DSC `.11`)
Non-hybrid invariant: `KernelBootWithSEPResolver` (`boot-sep`) stays `274` records on `22H390`.

## Executive Summary

Three distinct issues affect location, motion, and Weather on the `964`-record hybrid boot; none are caused by `locationd` crashing (Round 4's `KernelHybridWorkloopFlagResolver` resolved the `EVFILT_WORKLOOP` crash loop):

| Severity | Issue | Evidence Level | Owner / Fix |
| --- | --- | --- | --- |
| **P0 (cross-track)** | Direct `libusrtcp.dylib` TCP channel flows fail with `nw_protocol_tcp_signal_error: 60` (`ETIMEDOUT`) in a median `3.375 ms` (before peer `SYN-ACK`), causing `Weather`, `WeatherWidget`, `geod`, `nsurlsessiond`, `cloudd`, `trustd`, and `prod` requests to fail with `NSURLErrorDomain -1001`, while QUIC/HTTP-3 (`libquic.dylib`) succeeds. | Live device `idevicesyslog` (`weather_syslog.txt`, `282,415` lines) | Track 5 (`@discord-net-ws`, alerted in board `#10`; see `KernelHybridSkywalkSysctlsResolver`) |
| **P1 (fixed here)** | `AppleSPU` `devmotion` `VendorDefined` HID reports (`0xff0c` / usages `4, 5, 7, 8`) remain `100`/`52` bytes in `22H390`, whereas `24B156` `CoreMotion` and `locationd` require `108`/`60` bytes (+8-byte trailing field, default sentinel `0x00000000_bf800000`). Every live report is dropped (`451x` `<Fault>: Bad device motion report` in `weather_syslog.txt`, `391x` in 14 s `maps_gps_syslog.txt`). | Live device `idevicesyslog` + `ioreg` + `22H390`/`24B156` static disassembly + real-`22H390` resolver test | **`KernelHybridDevMotionResolver`** (`43` records; cave inside `com.apple.kernel.__TEXT_EXEC,__text` at `headSlackWords = 2816`, `0xe4b798..0xe4b838`, disjoint from Round 5 `KernelHybridSkywalkSysctlsResolver` at `0xe4b398..0xe4b570`). Pending wiring, boot kernelcache rebuild, and hardware re-test. |
| **P1 (Data-volume schema)** | `CLWifiLocationDatabase` logs `<Fault>: #Warning fFindByMacAddressCachedStmt is not valid in CLWifiLocationDatabase!` (`92x` in `weather_syslog.txt`, `111x` in 14 s `maps_gps_syslog.txt`). `24B156` `locationd` adds `AlsQueryTimestamp` (`deleteByAlsQueryAge`, `fFindByMacAddressCachedStmt`), and none of its `ALTER TABLE` migrations cover `WifiLocation`. | Live device `idevicesyslog` + `22H390`/`24B156` `locationd` binary diff | Documented only (Data-protection encrypted `cache_encryptedB.db` was **not** mutated on live device). Needs backup/regeneration decision during hybrid transplant/provisioning or clean Data cache reset. |
| **Healthy / Checked** | `locationd` (`0` crashes on `964`-record boot), `weatherd` (no crashes), `CoreLocation` authorization (`AuthorizedWhenInUse`), `AppleEmbeddedGPS` (`IOExternalMethodDispatch` `[0..8]` ABI-identical between `22H390` and `24B156`), and benign `CLIoHidInterface` skip logs for absent `{65292, 24}` / `{65280, 50}` sensors. | Live device `idevicesyslog` + `launchctl` + `kc22`/`kc24` static comparison | No fix required (`gpsd` `runs=5, exit=255` remains an open runtime observation). |

---

## 1. Cross-Track P0: Direct `libusrtcp.dylib` TCP `ETIMEDOUT (60)` (Weather / `geod` Hangs)

### Live Evidence (`weather_syslog.txt`, `282,415` lines captured around `uiopen --bundleid com.apple.weather`)
- Total `tcp signal error: 60` events: **`257`**:
  - `prod(libusrtcp.dylib)`: `95`
  - `geod(libusrtcp.dylib)`: `57`
  - `nsurlsessiond(libusrtcp.dylib)`: `53`
  - `Weather(libusrtcp.dylib)`: `40`
  - `WeatherWidget(libusrtcp.dylib)`: `7`
  - `cloudd(libusrtcp.dylib)`: `3`
  - `trustd(libusrtcp.dylib)`: `2`
- `tcp_output flags=[S]`: **`247`**; `tcp_input flags=[S.]`: **`247`** (peer `SYN-ACK` arrives after the flow has already transitioned to `CLOSED`).
- Median SYN-to-`ETIMEDOUT (60)` latency: **`3.375 ms`** (min `0.271 ms`, max `3846.8 ms` across `243` measured flows, pre-compaction analysis on the same capture).
- `NSURLErrorDomain` `-1001` occurrences: **`209`** (including `Can't get home and work location due to error:Domain=NSURLErrorDomain, Code=-1001`).
- Meanwhile QUIC/HTTP-3 (`libquic.dylib`) works: **`6`** `protocol="h3"` hits in `weather_syslog.txt`, and `locationd` already holds Wi-Fi location availability (`24` `hasLatLon,1` events).
- Alerted `@discord-net-ws` in board `#10` so the transport root cause stays owned by Track 5.

---

## 2. P1 Fix: `devmotion` HID Report Size ABI (`100->108` / `52->60` Bytes)

### Root Cause Evidence (Live + Static)
- **Live device symptoms:**
  - `SpringBoard(CoreMotion)[379]` emits **`451x`** `<Fault>: Bad device motion report,type,<private>,size,<private>` in `weather_syslog.txt` and **`391x`** in `14 s` `maps_gps_syslog.txt` (60 Hz / `ReportInterval = 16667` on `{0xff0c, 5}`), dropping all device-motion samples.
  - `ioreg` reports `ReportDescriptor` length `0x64` (`100` bytes) on `devmotion` (`65292/4`), `devmotion6` (`65292/5`), and `devmotion10` (`65292/8`).
- **Expected report-size tables (`uint64_t[4]` for report types `1..4`):**
  - `22H390` `locationd` (`0x1b773c8`): **`(5, 100, 52, 52)`**
  - `24B156` `locationd` (`0x1bb9950`): **`(5, 108, 60, 60)`**
  - `24B156` `CoreMotion` (`dyld_shared_cache_arm64e.11`, `fo=0x734060`): **`(5, 108, 60, 60)`**
- **New trailing 8-byte field & sentinel provenance:**
  - `24B156` `CoreMotion` type 2 (`0x1a874b33c`): `ldur d0, [x23, #0x64]; stur d0, [x19, #0x74]`
  - `24B156` `CoreMotion` type 3/4 (`0x1a874b17c`): `ldur d0, [sp, #0x94]; stur d0, [x19, #0x74]`
  - `24B156` `locationd` (`0x1005834f8`): `ldur d0, [sp, #0x94]; stur d0, [x19, #0x74]`
  - Default uninitialized sentinel for `[out + 0x74]` is bit-for-bit identical in both `24B156` `CoreMotion` (`DSC.11`, `fo=0x732270`) and `24B156` `locationd` (`0x1bb3de0`): **`000080bf 00000000`** (`uint64_t = 0x00000000_bf800000`, i.e., `float -1.0f` followed by `uint32_t 0`).
- **Kernel delivery path (`22H390` `kc22`):**
  - `AppleSPU` groups `usagePage == 0xff0c` with usages `{4, 5, 7, 8}` (`0x243163c..0x2431664`).
  - `AppleSPU` (`0x245a9f8..0x245aa10`) calls `IOHIDEvent::vendorDefinedEvent` (`0x2b1ed14`) with `usagePage = [x19, #0x100]`, `usage = [x19, #0x104]`, `version = 0` (`mov w3, #0`), `data = x21`, `length = x0`, `options = 0` (`mov w6, #0`).
  - In `22H390` `kc22`, `IOHIDEvent::vendorDefinedEvent` contains the unique 3-word pattern `strh w25, [x8, #0x10]; strh w24, [x8, #0x12]; stp w22, w21, [x8, #0x14]` (`0x2b1edc8`), calls `initWithCapacity` with `add x1, x27, #0x1c` (`0x2b1ed9c`), and calls `_memcpy` (`0xe409b0`) directly at `0x2b1ede0`.
  - Note: `24B156` `kc24.bin` matches the same 3-word sequence at `0x2a05ebc` (calling a local `IOHIDFamily` stub at `0x2a42d0c`), but its largest zero run in `com.apple.kernel.__TEXT_EXEC,__text` (`0x31b1000..0x3a4a34c`) is only `16` words (`0x31b1f00..0x31b1f40`), so `KernelHybridDevMotionResolver` fails closed on `24B156`.

### Semantic Fix: `KernelHybridDevMotionResolver` (`43` records)
Files created:
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridDevMotionResolver.swift`
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridDevMotionResolverTests.swift`

Key design invariants:
- **Zero hardcoded runtime offsets:** discovers `IOHIDEvent::vendorDefinedEvent` semantically from the unique 3-word header store sequence and validates 13 surrounding fixed instructions plus branch targets.
- **Cave placement:** `com.apple.kernel.__TEXT_EXEC,__text` (`0xe44000..0x1629bcc`), largest zero run `0xe48b98..0xe4c000` (`3,354` words). Using `headSlackWords = 2816`, `tailReserveWords = 448` places the `40`-word (`160`-byte) shim at `0xe4b798..0xe4b838` (`138` words after Round 5 Track 5's `KernelHybridSkywalkSysctlsResolver` at `0xe4b398..0xe4b570`, `423` words before `kernel.exec-handle-sugid` starting at `0xe4bed4`, `0` byte overlaps with the live `964`-record `boot-kernel.json` or Track 5). Moved from `headSlackWords = 2560` after board `#20` cave-collision notice from `@discord-net-ws`.
- **3 inline edits (`22H390` observed locations, discovered dynamically):**
  - `prepare-hook` (`0x2b1ed98`): `mov w27, w21` -> `bl prepareCave`
  - `alloc-size` (`0x2b1ed9c`): `add x1, x27, #0x1c` -> `add x1, x21, #0x1c` (allocates `136` or `88` bytes)
  - `copy-and-pad-hook` (`0x2b1ede0`): `bl _memcpy` -> `bl copyCave`
- **40-word shim (`prepareCave` = 29 words, `copyCave` = 11 words; verified via `r2` disassembly):**
  - `prepareCave`: preserves zero-extended `origLen` in both `x27` and `x21`; expands `w21` only when `data (x20) != NULL`, `version (w22) == 0`, `(usagePage & 0xffff) == 0xff0c`, `(usage & 0xffff) in {4, 5, 7, 8}`, and either `(origLen == 100 && data[0] == 2)` -> `108` or `(origLen == 52 && data[0] in {3, 4})` -> `60`. Scratch `w8`/`w9` are dead at the hook site.
  - `copyCave`: fast path (`w21 == w27`) tail-branches directly to `_memcpy` (`±128 MB` range, zero stack traffic). Expanded path saves `x29`/`x30` (16-byte aligned SP), calls `bl _memcpy`, reloads `event->_data` from callee-saved `x19`, adds zero-extended `x27`, loads `movz w9, #0xbf80, lsl #16` (`x9 = 0x00000000_bf800000`), and writes `stur x9, [x8, #0x1c]` (effective destination `event->_data + 0x80` or `+ 0x50`, both 8-byte aligned and inside the allocated `136`/`88`-byte buffer), then restores `x29`/`x30` and returns via `ret`.
- **Fail-closed idempotency:** enforces all-clean or all-patched consistency across all `43` records; recovers `_memcpy` from both `b _memcpy` (word 31) and `bl _memcpy` (word 33) when re-resolving an already-patched image and rejects any mismatch, missing/duplicate anchor, bad context, corrupt shim word, or insufficient cave.

### Exact Wiring Snippets (Shared Files Intentionally Not Edited)

1. `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (inside `KernelBootHybridSEPResolver.resolve(in:)`, after line 198):
```swift
            + KernelHybridWorkloopFlagResolver().resolve(in: image)
            + KernelHybridDevMotionResolver().resolve(in: image)
```
2. `Sources/Liter8CLI/Support.swift`:
   - In the kernel resolver alias map (after line 67):
```swift
        "hybrid-devmotion": KernelHybridDevMotionResolver.name,
```
   - In `resolveKernel` switch (after line 325):
```swift
    case KernelHybridDevMotionResolver.name:
        try options.requireNoTuning(resolver: name)
        return try KernelHybridDevMotionResolver().resolve(in: image)
```
3. `Sources/Liter8CLI/PatchCommands.swift` (help text after line 32):
```text
              hybrid-workloop-flag, hybrid-devmotion, ppl-allow-invalid, vm-fault-cs-bypass,
```
4. `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`:
   - Add `"kernel.hybrid-devmotion.prepare-hook"` and `"kernel.hybrid-devmotion.copy-and-pad-hook"` to the required IDs list (lines 610–621).
   - Bump expected count on line 625 (`964 + 43 = 1007` standalone, adjusted for any other merged Round 5 tracks).

---

## 3. P1 Data-Volume Issue: `CLWifiLocationDatabase` `AlsQueryTimestamp` Schema Mismatch

- **Live symptom:** `locationd[79]` logs `<Fault>: #Warning fFindByMacAddressCachedStmt is not valid in CLWifiLocationDatabase!` **`92x`** in `weather_syslog.txt` and **`111x`** in `14 s` `maps_gps_syslog.txt`, breaking cached Wi-Fi AP lookup statements.
- **Static binary diff (`22H390` vs `24B156` `/usr/libexec/locationd`):**
  - `AlsQueryTimestamp`: `0` hits in `22H390`, **`5`** hits in `24B156` (includes `alsDatabasePurgeThresholdByAlsQueryTimestamp`).
  - `deleteByAlsQueryAge`: `0` hits in `22H390`, **`5`** hits in `24B156` (`void CLWifiLocationDatabase::deleteByAlsQueryAge(CFTimeInterval, CFAbsoluteTime)`).
  - `fFindByMacAddressCachedStmt`: `0` hits in `22H390`, **`1`** hit in `24B156` (`#Warning fFindByMacAddressCachedStmt is not valid in CLWifiLocationDatabase!`).
  - `ALTER TABLE` migration strings: `24` in `22H390` (`0` Wifi/Als/Mac hits), `25` in `24B156` (`0` Wifi/Als/Mac hits).
  - `24B156` `locationd` `0x10078d8f4` constructs a `SELECT ` query referencing `AlsQueryTimestamp`; because the repo has **zero** references to `locationd` cache handling in `scripts/` or `device/` (`git grep -n locationd -- scripts/ device/` returned empty), a retained `22H390` Data-volume `cache_encryptedB.db` lacks the `AlsQueryTimestamp` column and fails statement preparation on every boot.
- **Action / safety note:** The live device's `cache_encryptedB.db` (`25.7 MB`, DataProtection-encrypted) was **not** modified or deleted during this investigation. If regenerating it is desired in a future hybrid transplant/provisioning pass, back up and rotate only the Wi-Fi cache DB with explicit operator consent (or verify on a fresh erase install), and confirm `fFindByMacAddressCachedStmt` faults drop to `0`.

---

## 4. Secondary Checks & Open Observations

- **`locationd` stability:** `0` crashes on the `964`-record boot (confirming Round 4's `KernelHybridWorkloopFlagResolver` eliminated the `EVFILT_WORKLOOP` crash loop). `com.apple.weather` authorization is `AuthorizedWhenInUse` (`limitsPrecision = false`).
- **`AppleEmbeddedGPS` (`gpsd`):** `com.apple.driver.AppleEmbeddedGPS` is ABI-identical between `22H390` (`kc22`) and `24B156` (`kc24`):
  - `__TEXT`: `0xa39`, `__DATA`: `0x201`, `__DATA_CONST`: `0x1c18`, `pacibsp` count: `79` in both.
  - All `9` `IOExternalMethodDispatch` slots (`[0]..[8]`, `kc22` `fo=0xb608b0`, `kc24` `fo=0xd90960`) have identical `(scalarIn, structIn, scalarOut, structOut)`: `[0..4,6] = (1,0,0,0)`, `[5] = (0,0,2,0)`, `[7..8] = (0,0,1,0)`.
  - `gpsd` showed `runs = 5, last exit code = 255` in `launchctl` with `0` lines in `weather_syslog.txt`/`maps_gps_syslog.txt`; no kernel ABI mismatch was found in `AppleEmbeddedGPS`. Live Maps GPS fix re-test was blocked by intermittent SSH `Permission denied` (255) during the Maps trigger and by Track 5's TCP `ETIMEDOUT (60)` for `geod` reverse-geocoding.
- **Benign `CLIoHidInterface` logs:** `Skipping invalidated device with usage pair {65292, 24}` and `{65280, 50}` (`487x` each in `weather_syslog.txt`, `282x` each in `maps_gps_syslog.txt`) correspond to hardware usage pairs absent on `iPhone11,6` `ioreg`.
- **Expected transient cross-track errors:** `CLAudioAccessoryInterface` (`refreshBTDevice`/`getBTAddress`/`in ear status`, `1-2x`) reflects Track 7 (`bluetoothd` PCIe Skywalk transport failure, board `#11`).

---

## 5. Verification Results

All commands checked via direct exit codes (no `tail` pipes).

- `git diff --check`: `DIFF_CHECK_EXIT=0`
- `r2 -q -a arm -b 64 -m 0xe4b398 -c "pd 40" devmotion_shim_verify.bin`: exit `0` (all 40 words, internal relative branch targets, `mov w9, -0x40800000` / `0xbf800000`, and `stur x9, [x8, 0x1c]` decoded cleanly; relocating `cave` to `0xe4b798` only shifts the two PC-relative `_memcpy` branches by `-0x400` bytes).
- `swift test -c release --package-path /tmp/liter8-track6-r5-mirror --scratch-path /tmp/liter8-build-track6-r5 --filter KernelHybridDevMotionResolverTests > /tmp/track6-r5-test2.log 2>&1`: **`TEST_EXIT=0`**, **4/4 executed, 0 failed, 0 skipped** (`11.619 s`, post-relocation to `headSlackWords = 2816` / `0xe4b798..0xe4b838`):
  1. `testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel` (`0.000 s`) — passed
  2. `testFailsClosedOnMissingAmbiguousCorruptMixedAndSmallCave` (`0.001 s`) — passed (8 negative cases)
  3. `testResolvesDisjointFromBootKernelOnReal22H390Kernelcache` (`11.566 s`) — passed (exact `43` records, all `40` shim words strictly in `com.apple.kernel.__TEXT_EXEC,__text`, zero byte overlap with live `964`-record `boot-kernel.json` and `KernelBootHybridSEPResolver`, non-hybrid `KernelBootWithSEPResolver == 274`, guarded apply + idempotent re-resolve/re-apply)
  4. `testFailsClosedOnReal24B156Kernelcache` (`0.051 s`) — passed

### Unverified / Hardware Re-Test Required
- **`KernelHybridDevMotionResolver` on live hardware:** requires coordinator wiring + boot kernelcache rebuild + reboot. Discriminating test: capture `idevicesyslog` after boot and verify `SpringBoard(CoreMotion)` `Bad device motion report` drops from `~28/s` to `0` and `CoreMotion` delivers live attitude/gravity updates without panics or regressions to non-motion HID events (touch, buttons, ALS).
- **Weather / Maps end-to-end loading:** additionally requires Track 5's `libusrtcp.dylib` / Skywalk fix (`ETIMEDOUT 60`) and (for cached offline Wi-Fi AP lookup) resolving the `CLWifiLocationDatabase` `AlsQueryTimestamp` schema mismatch.
- **`gpsd` `exit 255`:** monitor live `idevicesyslog -p gpsd` outdoors/under Maps navigation once TCP/geod and `devmotion` are healthy.
