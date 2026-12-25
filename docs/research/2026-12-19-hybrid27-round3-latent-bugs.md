# Round 3 Hybrid iOS 27.2.1 (`24B156`) on `22H390` (`iPhone11,6` / `d331pap`) Latent Bug Audit

- **Date:** 2026-12-19
- **Track:** Track 5 (`deep-latent-audit`)
- **Primary device evidence:** Live booted `iPhone11,6` (`d331pap`, `22H390` 590-record boot at `11:22:44`, `/tmp/boot590_syslog.txt`, CrashReporter inventory via `live_diag1.txt`, 28 unpacked diagnostic files in `bundle3.txt`)
- **Static firmware evidence:** `22H390` `kernelcache.release.iPhone11,2_4_6`, `24B156` `kc24.bin`, read-only mounted `22H390` (`094-32673-046.dmg`) and `24B156` (`141-09290-223.dmg`, `141-10319-234.dmg`)
- **Constraint check:** No core daemons disabled, no hardcoded runtime offsets, no shared wiring files edited, non-hybrid `boot-sep` (`274` records on `22H390`) untouched, live device not rebooted/wiped/modified.

---

## 1. Prioritized Audit Summary

| Priority | ID | Subsystem / Symptom | Root Cause Status | Fix / Deliverable | Evidence Level |
| --- | --- | --- | --- | --- | --- |
| **P0** | #1 | `Sandbox.kext` `mpo_priv_grant` returns `EPERM (1)` for **all** `uid != 0` daemons (`terminusd` 9x SIGTRAP, `trustd`, `CommCenter`, `mDNSResponder`, `audiomxd`, `sharingd`, `appstored`, `securityd`, `cameracaptured`) | **Confirmed, disassembly-proven** | `KernelHybridPrivGrantResolver.swift` + unit/22H390 tests (entitlement-preserving trampoline; pending wiring into `KernelPlanResolvers.swift` & hardware boot) | Exact-firmware disassembly + synthetic + exact-`22H390` resolver tests (hardware boot **unverified**) |
| **P0** | #2 | `locationd` `Cohort:0` crash loop (`24x` `.ips`, `2x` `cpu_resource` 63% spin, `1x` `stacks: Heartbeat underflow`) | **Faulting path isolated; root cause pending** (`T7.sp + 0x1740` / `+ 0x880` stale stack `dc` across 3 boots) | No speculative patch applied; exact repro evidence & discriminating test documented below | Live hardware crash logs + binary disassembly of `locationd` & `24B156` `libdispatch` |
| **P1** | #3 | Missing `22H390` A12 board assets (`D321`/`D331`/`D331p`/`g11p`): `audiomxd` (`VirtualAudio` timeout + 80x `std::logic_error`), `cameracaptured` (`CMCapture` `plistURL` / `H10ISP 0xE00002E3`), Thermal/EventTiming/Battery/kpep | **Confirmed via DMG diff & syslog** (`297` missing `D331p` files, `20.61 MB`) | Standalone `scripts/hybrid_board_assets.py` + `Tests/test_hybrid_board_assets.py` (pending wiring into `scripts/hybrid_rootfs.py` & device test) | Exact DMG comparison + dry-run + unit tests (hardware boot **unverified**) |
| **P1** | #4 | `SpringBoard-2026-12-19-103644.ips` `SIGABRT` in `CoreMotion` (`CMWakeGesturePhone.mm:591`) | **Assert site proven** (`cmp w2, #0xc; b.hs assert`); source of `w2 >= 12` unverified | Cross-track note; capture `w2` from `AOP`/motion event before patching | Live `.ips` + `CoreMotion` disassembly |
| **P1** | #5 | `QuartzCore` Liquid Glass archive misses (`46x` `<Fault>` in `boot590_syslog.txt`) | Cross-track (Track 3 `liquid-glass-ui-2`, #16 — no intentional exit on tint change; JIT fallback 39/39 OK) | Not duplicated here | Live syslog + Track 3 #16 |
| **P2** | #6 | `chronod-2026-12-19-112247.ips` (`1x` `QuartzCore::query_displays()` abort on latest boot vs `16x` earlier) + `1,078x` `Code=-50` host-app lookup debug logs | Early-boot display-warmup race hypothesis (11:22:47 during `backboardd` 5.51s warmup) | Observe after Track 3 + P0 #1 fixes; no patch | Live `.ips` + syslog |
| **P2** | #7 | `usermanagerd[113]` (`USESSION_SET_UID` without `UserSessionID`; `userKeybagOpaqueData` error `2`) | Cross-track (Track 4 #12 `kpersona_pidinfo` `ESRCH` -> `ENOENT`) | Track 4 owns `l8roothidehooks.m` | Live syslog + Track 4 #12 |
| **P2** | #8 | `Preferences-112354/112436/112705/112839`, `TrollStoreLite-112537/112623`, `SpringBoard-103103` | Blocked/watchdogs on `CommCenter[106]` (`kNoBaseband` zeroed table in `24B156` `.19`, Track 2 #18) + `locationd` -> `identityservicesd` -> `passd` chain (Track 4 #12) | Resolving Track 2 #18 + P0 #1 + P0 #2 expected to clear stall | Live `.ips` + Track 2 #18 + Track 4 #12 |

---

## 2. Detailed Findings & Primary-Source Evidence

### P0 #1 — `Sandbox.kext` `mpo_priv_grant` Returns `EPERM (1)` for Every Non-Root Process

#### Root Cause
`KernelHybridSandboxResolver` (`eval-allow`, `22H390` file offset `0x2f8623c`, VA `0xfffffff009f8a23c`) redirects central `eval` (`0xfffffff009f8a1fc`) to its `SB_ALLOW` tail (`0xfffffff009f8a310`), returning `x0 = 0` (bit 33 = `0`).

Of all 172 callers of `eval_wrapper` (`0xfffffff009f7a16c`, 111 callers) and `eval` (`0xfffffff009f8a1fc`, 61 callers) in `22H390`, `mpo_priv_grant` (`0xfffffff009f7b3f0`, `mpc_ops + 0x9d0`) is the **only** caller with an inverted `SB_GRANT` (bit 33) check:

```asm
fffffff009f7b484  str   w1, [sp, #0xf0]      ; ctx.priv_id = priv
fffffff009f7b488  mov   x2, sp
fffffff009f7b48c  mov   w1, #0xb3            ; system-privilege
fffffff009f7b490  bl    0xfffffff009f7a16c   ; returns 0 under eval-allow!
fffffff009f7b494  tst   x0, #0x200000000     ; SB_GRANT (bit 33)
fffffff009f7b498  cset  w0, eq               ; returns EPERM (1) when x0 == 0!
```

`priv_check_cred` (`0xfffffff008325e70`) only skips `mac_priv_grant` (`0xfffffff008615b20`) when `uid == 0`. Every non-root daemon therefore receives `EPERM (1)` for **all** kernel privilege checks.

#### Verified Compiled `22H390` `system-privilege` Policy
In `22H390` `kc22`, `0x754dd0..0x754f20` holds a contiguous 43-node `filter 0x2a` (`privilege-id`) chain (terminating at `DENY` node `0x2791` = `01 00 00 00 00 00 00 00`, granting via unique `GRANT` node `0x014d` = `01 02 00 00 00 00 00 00`). All 45 references to `GRANT` node `0x014d` in the entire compiled policy sit inside `0x11f..0x14c`:
- 42 direct `filter 0x57` entitlement checks (`strBase = 0x7682c0`, exact `delta = +0` across all 43 `filter 0x57` nodes from `com.apple.private.vfs.setsize` @ `0x7752c0` to `com.apple.adjtime` @ `0x775a80`).
- 1 chained entry: `priv=1015` (`0x3f7`) routes through `filter 0x2b` attribute nodes `0x145`/`0x146` to `node 0x147` (`com.apple.private.kernel.override-cpumon`).

#### Confirmed Non-Root Victims (`24B156` LaunchDaemons + Entitlements)

| Daemon | `UserName` | Verified `24B156` Boolean Entitlements Matching `22H390` `priv_id` Table | Observed Failure |
| --- | --- | --- | --- |
| `terminusd` | `mobile` | `necp.policies`, `interface-control`, `socket-delegate`, `statistics`, `multipath_extended`, `skywalk.{observe-all,observe-stats,register-flow-switch,register-kernel-pipe,register-net-if,register-user-pipe}` | **9x `SIGTRAP`** (`095305*`, `102728*`, `112254`, `112255*`); `boot590_syslog.txt` logs `necp_session_set_session_priority: Session does not hold necessary entitlement to claim priority level 1` (`priv 0x2714`) |
| `trustd` | `_trustd` | `com.apple.private.network.socket-delegate` | 6x `necp_application_find_policy_match_internal: trustd(138) does not hold the necessary entitlement to delegate network traffic` (`priv 0x2711`) |
| `CommCenter` | `_wireless` | `necp.policies`, `interface-control`, `socket-delegate`, `statistics`, `uuid-policy`, `skywalk.{observe-all,observe-stats,register-kernel-pipe,register-user-pipe}` | Core cellular daemon stalled (Track 2 / Track 4 #12) |
| `mDNSResponder` | `_mdnsresponder` | `necp.policies`, `awdl.restricted`, `reserved-port`, `socket-delegate`, `validated-resolver` | DNS/mDNS privilege loss |
| `audiomxd` | `mobile` | `kernel.audio_latency`, `override-cpumon`, `system-override`, `work-interval`, `necp.policies`, `interface-control`, `socket-delegate` | `listener failed to activate: xpc_error=[1: Operation not permitted]` |
| `sharingd` | `mobile` | `interface-control`, `socket-delegate`, `skywalk.{register-kernel-pipe,register-user-pipe}` | Privilege loss |
| `appstored` | `mobile` | `com.apple.private.network.socket-delegate` | Network delegation loss |
| `securityd` | `mobile` / `_securityd` | `com.apple.private.network.socket-delegate` | Network delegation loss |
| `cameracaptured` | `mobile` | `override-cpumon`, `system-override`, `work-interval` | Real-time/QoS/power privilege loss |

(`locationd` runs as `root`, so it is **not** a `mpo_priv_grant` victim; its `xpc_error=[1: Operation not permitted]` lines are a separate issue.)

#### Semantic Fix
Created:
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridPrivGrantResolver.swift`
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridPrivGrantResolverTests.swift`

Rather than unconditionally granting all privileges (`mov w0, #0`), the resolver:
1. Semantically finds `Sandbox`'s `mac_policy_conf` -> `mpc_ops` -> unique `mpo_priv_grant` hook matching `str w1, [sp, #0xf0]; mov x2, sp; mov w1, #0xb3; bl <eval_wrapper>; tst x0, #0x200000000; cset w0, eq`.
2. Semantically locates `Sandbox`'s `copyEntitlement` helper (`0xfffffff009f9c680` via `"AppleMobileFileIntegrity"` -> AMFI init -> unique caller), `OSObject::release` stub (`0xfffffff009f75bac`), and `isOSBooleanTrue` helper (`0xfffffff009f762b0` via `"OSBoolean"` -> `OSBoolean::gMetaClass` GOT slot -> `safeMetaCast` + vtable `+0x88`).
3. Semantically extracts and validates all 43 `(privID, cstrOffset)` entries directly from the `22H390` compiled `system-privilege` decision tree (uniquely anchored by `1000` -> `com.apple.adjtime`, verifying every string record and unique `GRANT`/`DENY` terminals).
4. Allocates a 122-record patch (`35` code words + `43 * 2` table words + `1` `BL` hook; trailing `{0, 0}` sentinel pair reserved in cave space and verified zero without emitting zero-to-zero records) in `com.apple.kernel` `__TEXT_EXEC` padding using `headSlackWords = 1536`, `tailReserveWords = 1024` (disjoint from `Sysctl`@64, `IOMFB`@256, `HIDEvent`@512, `IOGPU`@1024, and tail-allocated `exec-handle-sugid`).
5. Replaces only `BL eval_wrapper` with `BL <cave>`. The cave guards `cred == NULL` / `-1`, looks up `priv_id`, calls `copyEntitlement` -> `isOSBooleanTrue` -> `releaseOSObject`, and returns `0x200000000` (`SB_GRANT`) **only** when the caller holds that exact entitlement as boolean `true`, returning `0` (`EPERM`) otherwise.

**Note on `priv=1015`:** In stock `22H390`, `priv=1015` checks two `filter 0x2b` attributes before falling back to `com.apple.private.kernel.override-cpumon`. Our trampoline strictly requires `com.apple.private.kernel.override-cpumon = true` (fail-closed, never grants unconditionally).

**Unverified on hardware:** Needs coordinator wiring into `KernelPlanResolvers.swift`, a rebuilt hybrid boot kernelcache (`590 + 122 = 712` records, or `744` combined with Track 1's 32 `Skywalk` records), and a hardware boot verifying `terminusd` stays alive, `trustd` stops logging delegation denials, and unentitled apps remain denied.

---

### P0 #2 — `locationd` `Cohort:0` Stack Continuation Corruption & 63% CPU Spin

- **Scope:** Runs as `UserName = root` (NOT caused by `mpo_priv_grant`). Track 4 (#12) places `locationd` inside the live `CommCenter[106] -> locationd[392] -> identityservicesd[65] -> passd[91]` deadlock chain blocking `TrollStoreLite` and `Preferences`.
- **Three confirmed failure modes in `bundle3.txt` (all `24B156`, all on `Cohort:0`):**
  1. **Invalid branch target (`112246.000`, `112253`):** `EXC_BAD_ACCESS / SIGKILL` (`CODESIGNING / Invalid Page`) at `pc = 0xffffff8000000000`, `x0 = 0x100000000000`, `x1 = 0xfffff00000000000` inside `_dispatch_client_callout+16 <- _dispatch_lane_serial_drain+644`. In **both** crashes, `x25` (`0x16dd8d5e0` / `0x16fedd5e0`) equals **`T7.sp + 0x1740`** where `T7` (`CLClientManagerSilo`, `x28 = 0x20400`) is actively blocked in `kevent_id <- _dispatch_kq_poll <- _dispatch_event_loop_wait_for_ownership <- __DISPATCH_WAIT_FOR_QUEUE__ <- _dispatch_sync_f_slow <- LocationSupport+0x3438 <- locationd+0xcdff80 <- LocationSupport+0x1ee8 <- ... <- locationd+0x58ba8 (dispatch_once) <- ... <- locationd+0x856a6c (dispatch_once) <- LocationSupport+0xc9bc <- LocationSupport+0x154c`.
  2. **RO-data atomic write (`112308`, `102722`, `095259.000`):** `EXC_BAD_ACCESS / SIGBUS` (`KERN_PROTECTION_FAILURE`) inside `_dispatch_set_priority_and_voucher_slow+252` (`_voucher_retain(x1)`), where `x1` resolves to read-only `CFString @"com.apple.locationd"`. In **all three** boots, `x25` (`0x16fa35fe0` / `0x16e131fe0` / `0x16b6e5fe0`) equals **`T7/T8.sp + 0x880`** where `CLMotionStateSilo` is actively blocked in `kevent_id <- ... <- _dispatch_sync_f_slow <- LocationSupport+0x3438 <- locationd+0x64d74 <- LocationSupport+0x1ee8 <- ... <- locationd+0x69fc9c (dispatch_once)`.
  3. **CPU spin (`locationd.cpu_resource-2026-12-19-103508.ips`) & stackshot (`stacks-2026-12-19-111344.ips`):** 90s CPU in 142s (63%) spinning in `libdispatch + 0x1bf80` (`0x1af3e5f70..88`, `_dispatch_wait_for_enqueued`, waiting forever for `dc->dc_next` to become non-null); plus `reason: locationd: Heartbeat underflow` (`0xd1510c8d`).
- **Interpretation (hypothesis, not yet proven):** `Cohort:0` is draining a stale/overwritten stack `dispatch_sync_context_t` at a **deterministic** offset above `T7`'s active `kevent_id` frame (`+0x1740` for `CLClientManagerSilo`, `+0x880` for `CLMotionStateSilo`). Either an earlier `dispatch_sync` onto `Cohort:0` returned early from `_dispatch_event_loop_wait_for_ownership` (`kevent_id` flags `0x20400`, `ext[2]=0x3700000001`, `fflags=0x111/0x191` — note `kc22` has `enable_thread_bound_kqwl_support` and `exclusive_workloop` strings absent from `kc24`) without unlinking its stack `dsc`, or `LocationSupport` corrupted the cohort continuation linkage. No other daemon exhibited this `_dispatch_lane_serial_drain` stack-pointer signature.
- **Smallest discriminating test:** Extract `22H390` `libdispatch` from `22H390` cryptex-sys DSC and diff `_dispatch_event_loop_wait_for_ownership` / `_dispatch_sync_f_slow` against `24B156`, plus disassemble `24B156` `LocationSupport` `+0x3438`, `+0x1ee8`, `+0xc9bc`, `+0x154c`. On device (with diagnostic tooling), log `kevent_id` return codes and `fflags` on `locationd`'s `Cohort:0` / `CLClientManagerSilo` / `CLMotionStateSilo` threads.

---

### P1 #3 — Missing `22H390` A12 Board Assets (`audiomxd` & `cameracaptured`)

`hybrid-overlay-manifest.json` currently copies only 179 donor files (`AppleBCMWLAN.dext`, `AGXMetalA12.bundle`, `jetsamproperties.*`, `MTLCompiler.framework`, bluetooth firmware). Comparing mounted `22H390` vs `24B156` DMGs confirms **all** A12 (`D321`/`D331`/`D331p`/`g11p`) calibration assets are absent from `24B156`:

- **`audiomxd` (`VirtualAudio[146]`):** `boot590_syslog.txt` reports `vaemGetVirtualAudioDeviceIDs: Timeout occurred`, `No Audio Device Available. This is a serious error.`, and 80+ `VirtualAudio_PlugIn.mm:6049 EXCEPTION (std::logic_error)`. Missing in `24B156`:
  - `Library/Audio/Tunings/{D321,D331,D331p}` (705 files missing across 3 boards)
  - `System/Library/Audio/Tunings/{D321,D331,D331p}` (3)
  - `System/Library/PrivateFrameworks/MediaExperience.framework/{D321,D331,D331p}` (39)
- **`cameracaptured` (`CMCapture[70]`):** `boot590_syslog.txt` reports 7x `FigCaptureModelSpecificSupport.m:315` (`plistURL`), `FigCaptureCameraParameters.m:339`, `H10ISP.mediacapture: Could not power on camera: 0xE00002E3`. Missing in `24B156`:
  - `CMCapture.framework/{D321,D331,D331p}` (6)
  - `System/Library/Isp/afpp/{d321,d331,d331p}/ispane.afpp` (3)
  - `ACTFramework.framework/{D321,D331,D331p}` (3)
  - `MediaToolbox.framework/{D321,D331,D331p}` (21)
  - `System/Library/VideoProcessors/{DepthProcessorV1,DisparityV3,MattingV2,MetalFilter,SDOFRenderingV3,UB,VideoStabilizationV2}.bundle/g11p` (20)
  - `CMImaging.framework/g11p`, `Portrait.framework/g11p`, `AppleCVAPhoto.framework/Resources/g11p` (9)
- **Platform calibration assets missing in `24B156`:**
  - `System/Library/EventTimingProfiles/{D321,D331,D331p}.{Default,Touch}.plist` (6)
  - `System/Library/PPM/BatteryModels/{D321,D331p}` (6)
  - `System/Library/ThermalMonitor/{D321AP,D331AP,D331pAP}-Info.plist` (3)
  - `usr/share/kpep/a12.plist` (1)
- **Not included in `hybrid_board_assets.py` (Track 2 scope):** `Carrier Bundles` `overrides_D321_D331_N841*` and `usr/lib/bbmasks/{D321,D331,D331p}_*.kdm`.

#### Fix / Deliverable
Created standalone, pure-stdlib, fail-closed:
- `scripts/hybrid_board_assets.py`
- `Tests/test_hybrid_board_assets.py`

Verified via `--dry-run` on mounted `22H390` vs `24B156` DMGs:
- `board: D331p`, `missingCount: 297`, `alreadyPresentCount: 0`, `totalMB: 20.61` (`audio: 249`, `camera: 40`, `platform: 8`), zero symlinks/errors.
- Unit tests: `4/4` pass (`0.047s`), covering staging, SHA-256 verification, idempotency, category filtering, unknown board rejection (`D421`), missing donor rejection, symlink rejection in donor & target, and traversal rejection.

**Unverified on hardware:** Needs coordinator wiring into `scripts/hybrid_rootfs.py` and hardware check that `audiomxd` initializes `VirtualAudio` and `cameracaptured` clears `FigCaptureModelSpecificSupport` `plistURL` asserts. Note `H10ISP` `0xE00002E3` and `BWPreviewStitcherNodeCoreImageArchive_bin.metallib` could still need separate follow-up once plists are present.

---

### P1 #4 — `SpringBoard-2026-12-19-103644.ips` (`CoreMotion` `SIGABRT`)

- `EXC_CRASH / SIGABRT`: `__assert_rtn <- CoreMotion+0xc1b9c <- CoreMotion+0x3a210`.
- Disassembly of `CoreMotion` (`0x1a8807b40..0x1a8807b98`) shows `+[CMWakeGestureManager toConfig:]` (`0x23b`) and `+[CMWakeGestureManager toPropertyC:]` (`CMWakeGesturePhone.mm:591`, `0x24f`): `cmp w2, #0xc; b.hs assert`. Caller `0x1a87801f4`/`0x1a8780208` loads `w2` from `[sp, #0x1c]` / `[sp, #0x18]`.
- Did not recur on the `11:22` boot (`boot590_syslog.txt` has 0 `WakeGesture` matches). Smallest discriminating test: capture the offending `w2` value (`>= 12`) when toggling raise-to-wake / tap-to-wake on hardware.

---

## 3. Core Subsystem Audit Matrix

| Subsystem | Live Crash (`24B156` `11:22` boot) | Key Log / Static Finding | Status |
| --- | --- | --- | --- |
| `WebContent` / `BrowserEngineKit` | **0** (`9` `BrowserEngineKit.Intermediary` `.ips` are historical `22H390`, Dec 17–18) | 0 errors/faults in `boot590_syslog.txt`; binaries live in `cryptex-sys` (`mnt-24c-ro`) | **Unverified interactively** (needs Safari load test after P0 #1) |
| `appstored` | **0** | `UserName = mobile`; holds `com.apple.private.network.socket-delegate` (P0 #1 victim); 7 debug bundle warnings | **Affected by P0 #1**; interactive download untested |
| `audiomxd` | **0** | `UserName = mobile`; holds 7 `mpo_priv_grant` ents (P0 #1 victim); `xpc_error=[1]`; `VirtualAudio` timeout + 80x `std::logic_error` (P1 #3) | **Affected by P0 #1 + P1 #3** |
| `cameracaptured` | **0** | `UserName = mobile`; holds 3 `mpo_priv_grant` ents (P0 #1 victim); `plistURL` assert + `H10ISP 0xE00002E3` (P1 #3) | **Affected by P0 #1 + P1 #3** |
| `securityd` / `secd` | **0** | `UserName = mobile`/`_securityd`; holds `com.apple.private.network.socket-delegate` (P0 #1 victim); `No CK account present`; `keybagd.log.0` clean across 09:52/10:27/11:22 boots | **Affected by P0 #1**; Keychain/SEP runtime otherwise clean |
| `usermanagerd` | **0** (`13` `.ips` are Dec 18 `22H390`) | `USESSION_SET_UID` without `UserSessionID` (2x), `userKeybagOpaqueData error :2` (Track 4 #12 `kpersona_pidinfo` `ESRCH` -> `ENOENT`) | Cross-track Track 4 |
| `iconservicesagent` | **0** | 0 errors/faults in `boot590_syslog.txt`; 14 ents, 0 `mpo_priv_grant` ents | No defect observed (interactive icon test pending) |
| `SpringBoard` / `backboardd` / `HID` | **0** on `11:22` boot (`17x` `backboardd` stopped after Round 2 AGX/IOGPU fix; `SpringBoard-103103` blocked on `CommCenter`; `SpringBoard-103644` `CoreMotion` assert) | 46x `QuartzCore` Liquid Glass shader faults (Track 3); `IOHIDEvent` fixed in Round 2 | Cross-track Tracks 2/3 + P1 #4 |
| `locationd` | **7x** at `11:22` (`24x` total, `2x` `cpu_resource`, `1x` `stacks`) | Deterministic `Cohort:0` `T7.sp + 0x1740` / `+ 0x880` stale continuation crash | **P0 #2 open** |
| `terminusd` | **3x** at `11:22` (`9x` total) | `SIGTRAP` in `-[NRDPolicySessionManager initManager]` due to `mpo_priv_grant` `EPERM` (`priv 0x2714`) | **P0 #1 fixed in resolver** (pending boot verification) |
| `chronod` | **1x** at `11:22:47` (`24x` total incl. earlier boots) | `QuartzCore::query_displays()` early-boot race during `backboardd` warmup; `1,078x` `Code=-50` debug logs | **P2 #6** |

---

## 4. Complete CrashReporter `.ips` Inventory (`live_diag1.txt`, 44 families)

- **Live `2026-12-19-1122*`–`1128*` (latest 590-record boot):** `locationd` (7 of 24), `terminusd` (3 of 9), `chronod` (1 of 24), `Preferences` (4 of 5: `112354`, `112436`, `112705`, `112839` watchdogs), `TrollStoreLite` (2: `112537`, `112623` 20s launch watchdogs, Track 4 #12), `ResetCounter` (`112238`), `stacks` (`111344` `locationd: Heartbeat underflow`).
- **Round 1/2 boots (`2026-12-19-0540*`–`1036*`, stopped after AGX/IOGPU Round 2 or earlier):** `backboardd` (17), `contextstored` (14), `replicatord` (16), `healthappd` (3), `callservicesd` (1), `MTLCompilerService` (11), `SpringBoard` (2: `103103`, `103644`), `locationd.cpu_resource` (2: `101958`, `103508`), `ResetCounter` (4), `forceReset-full` (1, `22H390`), `com.apple.DriverKit-AppleBCMWLAN` (1, `055513`), `probe_full_gpu` (4), `probe_iogpu_res` (1), `probe_memless` (1).
- **Historical Dec 17–18 (`22H390` pre-hybrid):** `SiriSearchFeedback` (25), `fileproviderd` (17), `usermanagerd` (13), `BrowserEngineKit.Intermediary` (9), `Sileo` (9), `Files` (3), `RootHide` (2), `cloudd.diskwrites_resource` (2), `photoanalysisd.cpu_resource` (2), `Camera` (1), `JetsamEvent` (1), `Preferences-12-17` (1), `ResetCounter-12-18` (1), `SpringBoard.diskwrites_resource` (1), `assetsd.diskwrites_resource` (1), `biomesyncd.diskwrites_resource` (1), `chk` (1), `coreauthd` (1), `docprobe` (1), `iGhostVT` (1), `l8_dl_probe` (1), `nsurlsessiond.diskwrites_resource` (1), `probe_baseline` (1), `prod` (1), `test_exec_r` (1), `um_attr_dump` (1).

---

## 5. Required Minimal Wiring Diffs (Shared Files — Not Edited by Track 5)

### A. `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`
Inside `KernelBootHybridSEPResolver.resolve(in:)`, append `KernelHybridPrivGrantResolver().resolve(in: image)` to `extensions`:
```diff
             + KernelHybridIOGPUResolver().resolve(in: image)
             + KernelHybridPosixSpawnResolver().resolve(in: image)
+            + KernelHybridPrivGrantResolver().resolve(in: image)
```
*(Note: Also register `"hybrid-priv-grant": KernelHybridPrivGrantResolver.name` in `Sources/Liter8CLI/Support.swift` if standalone CLI resolution is desired, and update `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` expected `KernelBootHybridSEPResolver` count: `+122` for Track 5, `+32` if combined with Track 1's `KernelHybridSkywalkSchemaResolver` -> `590 + 122 = 712` or `590 + 32 + 122 = 744`.)*

### B. `scripts/hybrid_rootfs.py`
After staging the existing overlay directory, invoke `scripts/hybrid_board_assets.py` (using the selected board tag, e.g. `D331p`, derived from the workflow profile — never hardcoded for non-matching boards) to stage the missing audio/camera/platform assets into the overlay bundle and record `hybrid-board-assets-manifest.json` alongside `hybrid-overlay-manifest.json`:
```python
from hybrid_board_assets import stage_board_assets

stage_board_assets(
    donor_root=donor_mount,
    target_root=target_mount,
    output_dir=bundle_dir / "board-assets",
    board=board_tag,  # e.g., from BuildManifest / profile (D321, D331, D331p)
)
```
And copy `board-assets/` contents in `device/sshrd_hybrid_transplant.sh` (excluding `hybrid-board-assets-manifest.json`) with donor modes preserved.

---

## 6. Test & Verification Results

- `python3 -m unittest -v Tests/test_hybrid_board_assets.py`: **EXIT=0**, `4/4` tests passed in `0.047s`.
- `scripts/hybrid_board_assets.py --dry-run` on mounted `22H390` vs `24B156` (`D331p`): **EXIT=0**, `missingCount=297`, `alreadyPresentCount=0`, `totalMB=20.61` (`audio=249`, `camera=40`, `platform=8`).
- `swift test -c release --scratch-path /tmp/l8-build-audit --filter KernelHybridPrivGrantResolverTests`: **EXIT=0**, `3/3` tests passed in `6.210s` (`testFailsClosedOnMissingAmbiguousAndCorruptInputs` `0.002s`, `testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel` `0.001s`, `testResolvesAndStaysDisjointOnReal22H390Kernelcache` `6.208s` — exact `122` records, `0` collisions against all `590` existing `KernelBootHybridSEPResolver` records, combined apply + idempotent re-resolve passed).
- Not run / unverified: Full `make check`, combined boot with Track 1 (`Skywalk`) + Track 2 (`libTelephonyCapabilities`), and on-device hardware boot verification.
