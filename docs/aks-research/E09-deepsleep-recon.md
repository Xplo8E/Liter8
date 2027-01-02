# E09 — Deep-Sleep Blocked: Display LPM Firmware Path (SEP-less)

> **PARKED (2026-11-09).** Four sessions, four commits (d538f60 → 56596f9).
> Final state: the v1 "display LPM firmware blocks deep sleep" theory is
> RETIRED — `IOPMUBootLPMFWOK=0` and `Platform supports LPEM: 0` are
> stock-normal for n104ap (LPEM DT keys absent from stock DT; OLYHAL is the
> WLAN chip HAL, not display). loadavg mystery SOLVED (boot accounting
> impulse, not physical load). The REAL symptom: **the device WEDGES on
> untethered sleep entry** (hangs mid-transition, no panic: PMU
> PanicCount=0, no harvested panic log; button holds do the PMU reset).
> USB-attached boots never attempt sleep (verified clean, 2h). Death is
> only reproducible untethered; serial needs the cable. **Next step when
> resumed: boot-artifact kernel patch to bypass the AMFI
> kIOReturnNotPermitted gate on IOServiceOpen(IOPMrootDomain), then run
> `/var/root/force_sleep` (probe built, selector 2 = sleep command,
> decoded) with a Serialis capture attached to catch the wedge site live.**
> Artifacts: `research/aks-e09/` (kext slices + forcesleep probe), serial
> captures 2026-11-06_12-31-29 and 2026-11-08_08-36-57.

Date: 2026-11-07. Branch: research/e07-passcode-gate (analysis session; no device changes).
Related: issue #16 on GitHub (delayed black-screen freeze, d421ap — SEP-update timer, separate failure).
Evidence tags: [V] measured/decoded, [I] inference, [R] runtime-pending.

## DECODE RESULT (2026-11-07, second session — the gate decode is DONE)

**Verdict: the DT-injection fix is REFUTED, and the blocker is real LPM-firmware
absence, not a missing property.** The property is not injected by iBoot at all —
E09 v1's premise was wrong. Artifacts: `research/aks-e09/` (rebuilt kext slices +
`slices.json`), kernels loaded via ida-mcp headless workers.

### What the property actually is [V]

- `IOPMUBootLPMFWOK` is a **runtime IORegistry property published by the
  AppleDialogSPMIPMU driver** (`AppleDialogSPMIPMU.cpp`), not a device-tree entry:
  - `setLPMFWOK` (SPMIPMU slice sub_FFFFFFF0091E9AEC): reads a 4-byte PMU register
    at `(u16)driver+162 + 4` over SPMI (IOService vtable read/write +1440/+1448),
    clears/sets bit 1 by the FWOK argument, writes it back, logs
    `PMU-LPM: FWOK=%d FLAGS=0x%x`, then publishes the property via setProperty on
    the service. On any register-write failure it returns early and **publishes
    nothing and logs nothing** (the silent no-publish path).
  - Only caller: the `setProperties` override (`AppleDialogSPMIPMU.cpp:1460`,
    sub_FFFFFFF0091E890C), i.e. the property lands only when a boot dictionary is
    pushed into the driver's IOService::setProperties. Gate before the LPM block:
    `(u16)driver+164 != 0 && lpemRev == 1`; `pmu-lpem-rev` boot-arg/EDT defaults to
    1 when absent. The same handler applies `lpm0..lpm4`/`imgIdx`/`imgIdxFindMy`
    via setLPMCTRL (sub_FFFFFFF0091E9944 → publishes `IOPMUBootLPMCtrl` as an
    **OSDictionary**).
  - `AppleDialogSPMIPMU::start` (sub_FFFFFFF0091E4130) creates the internal LPEM
    control dictionary seeded with zeros, reads EDT `info-has_lpem`,
    `info-has_slpsmc`, `info-has_sysrst`, `info-has_mcurst`, publishes
    `IOPMUPrimary` for the primary instance.
- Reader, `AppleOLYHAL::deviceCheckLPEM` (OLYHAL slice sub_FFFFFFF008F8ED88):
  copyPrimaryPMU (sub_FFFFFFF008F8EBF0) = IOService matching class
  **AppleDialogSPMIPMU** filtered on the runtime-published `IOPMUPrimary`
  property → requires `IOPMUBootLPMFWOK != 0` (OSNumber) AND `IOPMUBootLPMCtrl`
  (OSDictionary) with any of `lpm1`/`lpm2`/`lpm3` nonzero. Any miss → the exact
  serial-log lines from v1. The deep-sleep interlock string
  `deepSleepLocked: port is not marked on` belongs to
  **com.apple.driver.AppleMultiFunctionManager** (the "AMFM" in the log).
- `lpem-workaround` = an OLYHAL check reading that key from its provider's
  property table (sub_FFFFFFF008F8A660); its consumer path is orphaned in IDA
  analysis — semantics UNDECODED, do not use blind.
- PMU firmware side: ApplePMPFirmware loads the PMP coprocessor via RTBuddy
  (`firmware-name`, reads IODeviceTree:/chosen and /arm-io/pmgr, pmp-* boot args);
  iBoot carries the `ApplePMUFirmware-26.40.1.Zc0b.debug` version string and our
  boot set ships PMP.img4.

### Why iBoot was never the setter [V]

`iBoot.24B119.raw` (md5 6aa31c3bb7f16915db4c1c2183927837, from the last-built
Ramdisk set) contains **zero** IOPMU/LPMFWOK strings — only the PMU firmware
version banner. There is no iBoot LPM-validation path to decode; the v1 gate
question "does iBoot's validation run and fail, or get skipped" is moot.

### Runtime state on our boot [V] (Serialis capture 2026-11-06_12-31-29, mined 2026-11-07)

```
AppleDialogSPMIPMU::start: Primary PMU detected       ← driver started, primary exists
PMU-LPM: lpms=0x0 lpmi=0x0 lpmi2=0x0                  ← setLPMCTRL ran, ALL-ZERO input
PMU-LPM: FWOK=0 FLAGS=0x0                             ← setLPMFWOK ran, LPM FW NOT OK
PMU-LPM: Log data is NOT valid. 0x0 0x0
PMU-LPM: LPMS cleared
Platform supports LPEM: 0                             ← ApplePPM::initLocal + AppleBTM::start
PMP started / RTBuddy(PMP): start (Oct 13 2026...)    ← PMP coprocessor ALIVE
AppleDialogSPMIPMURTC started!/tick read!/ending!
AppleOLYHALPlatformFunctionEmbeddedAMFM::deviceCheckLPEM:
    IOPMUBootLPMFWOK property not found               ← ×4, at t≈44s/56s/84s/103s
```

Reading: the boot dictionary DOES arrive and the driver DOES process it — but the
PMU's LPM firmware state is all zeros (FWOK=0). And since OLYHAL says the property
is *not found* rather than found-with-0, the FWOK publication itself never landed:
either the FWOK register write failed (silent early return) [I], or publication
targeted a different service instance than copyPrimaryPMU selected [I — less
likely; the RTC variant is a different class]. Either way the deeper fact stands:
**the LPM firmware images (lpm0..lpm4) were never loaded/validated on the PMU
coprocessor — `Platform supports LPEM: 0` confirms the platform-wide verdict.**

### Runtime probe (2026-11-07, boot after decode — tethered boot, SSH + ioreg)

Full `ioreg` dump taken ~2 min after boot (SSH up 0:01, **load average 442** — the
deep-sleep-blocked signature again). Three corrections/settlements:

1. **The properties ARE published on this boot** [V]: primary
   `AppleDialogSPMIPMU` (id 0x100000410, `IOPMUPrimary=1`) carries
   `IOPMUBootLPMFWOK = 0`, `IOPMUBootLPMCtrl = {lpm0..lpm4=0, imgIdx=0,
   imgIdxFindMy=0}`, `IOPMUBootStage = 48`, `IOPMUBootLPMFWSCC = 0`,
   `IOPMUBootLPMState = 0`, `IOPMUBootUPOState = 0`. The v1-capture
   "property not found" lines were a race (OLYHAL queried at t≈44-103s before
   publication) or a one-off write failure — publication works normally, and it
   honestly publishes 0.
2. **OLYHAL is the WLAN chip HAL, not the display HAL** [V — v1 attribution
   corrected]: its registry entry matches `IONameMatched = "wlan"`, vendor
   Murata, module `GODF`/`moana` (the WiFi/BT combo chip). `deviceCheckLPEM`
   therefore gates the COMBO CHIP's low-power path, and
   `AppleMultiFunctionManager` (`IONameMatched = "amfm"`, valid_clients =
   AppleBCMWLANPortInterfacePCIe / AppleOLYHALPortInterfacePCIe*) locks the
   combo chip's deep sleep. (n104ap is an LCD phone; the v1 "OLED display/AOD"
   story was implausible all along.)
3. **The platform-level block is real and separate** [V]: IOPMrootDomain has
   `IOSleepSupported = Yes` but `DriverPMAssertions = 256` (incl.
   `com.apple.pci.hostBridge.preventSleep`) and `IOPMSystemSleepType = 7`; plus
   `Platform supports LPEM: 0` from ApplePPM::initLocal in the serial capture.

Net: the FWOK=0 verdict comes from the PMU coprocessor genuinely not loading its
LPM firmware (lpm0..4 all zero), and it locks the WLAN/BT combo chip's deep
sleep; the SoC's own sleep is separately assertion-blocked. Nothing here is
fixable by property fabrication — the values are honestly zero.

### THIRD SESSION (2026-11-07, continued decode): the LPM/LPEM theory RETIRED

Deeper decode of the remaining gates overturned the v1+v2 story. Three findings:

1. **`Platform supports LPEM: 0` is a DEVICE-TREE key — and stock n104ap does
   not have it** [V]: `ApplePPMCPMSSystemCapabilityMonitor::initWithParent`
   (AppleT8030PPM slice, sub_FFFFFFF00938B2D8) reads DT key
   `cpms-use-lpem-data` from its provider, logs "Platform supports LPEM: %d"
   and publishes `UseLpemData`; the LPEM data banks come from DT `kLPEMDict`.
   The stock `devicetree.n104ap.stock.bin` contains **zero** occurrences of
   `cpms-use-lpem-data`, `kLPEMDict`, `LPEMData`, `info-has_lpem`,
   `pmu-lpem-rev`, `pmu-enable-ulpm`. Conclusion: the whole LPEM apparatus is
   per-board optional and dormant on stock iPhone 11 — `FWOK=0` and
   `LPEM: 0` are STOCK-NORMAL values for this board, not a Liter8 regression,
   and there is nothing honest to inject (the LPEMData banks do not exist
   either). Stock iPhone 11 deep-sleeps fine with the same zeros.
2. **No active sleep-prevention assertions** [V]: `DriverPMAssertionsDetailed`
   on the live boot holds exactly three entries —
   `com.apple.pci.hostBridge.preventSleep` (Assertions=1, **Level 0** =
   released), `com.apple.acipc.bb.preventSleep` (Assertions=1, **Level 0**),
   `en0` (Assertions=256, Level 255). `WakeOnMagicPacket` exists in the
   kernelcache; en0's bit 256 is the WoL capability flag, normal for an active
   WiFi interface, not a sleep blocker. The aggregate
   `DriverPMAssertions = 256` seen earlier is en0's mask, not a block.
3. **The en0/AMFM deep-sleep-locked state may still be real on the combo chip**
   [I] — but with the LPEM chain stock-normal, it cannot explain a
   stock-vs-tethered deep-sleep difference by itself.

**Where the arc stands:** every mechanism hypothesis for "deep sleep blocked"
has been retired with evidence. What remains genuinely unexplained is the
SYMPTOM itself: the warm device / battery drain / load 129-442 at ~0% CPU
observed on our boots. Candidate explanations now open (all unproven):
(a) the load average is miscomputed on the patched kernel (accounting side
effect of our patch set — 442 with 0% CPU run-queue is not physically normal),
(b) a stubbed path (SEP/AppleKeyStore stubs) busy-polls somewhere below the
process accounting, (c) deep sleep actually works and the symptom is
misattributed. The next session's concrete step is a DIRECT measurement, not
another decode: read the sleep counters (IOPMrootDomain sleep statistics /
`kern.sleeptime`/`kern.waketime` sysctls), let the device idle 30+ min, read
again, and correlate with battery level (AppleSmartBattery) — that decides
between (a)/(b)/(c) with data instead of another property chase.

### FOURTH SESSION (2026-11-07/08, measurement): the symptom re-scoped — WEDGE ON UNTETHERED SLEEP ENTRY

Direct measurement battery over live boots (force_sleep probe at
`research/aks-e09/forcesleep/`):

1. **(a) loadavg = boot-time accounting artifact, SOLVED** [V]: fresh boot
   reads 243 (1-min), decaying exponentially through 138/52/27 → steady ~3-7
   with every process at 0.0% CPU. `ps aux` shows zero userspace CPU. The
   historical "load 129-295/442" observations were the decay tail of a giant
   accounting impulse taken at boot — a miscomputed signal, not physical load.
2. **(b) stubbed-path busy-poll = CLEARED** [V]: `AppleSmartBattery`
   `InstantAmperage -81 mA` (near idle), `PowerTelemetryData SystemLoad
   ~1.7 W` (screen-state dependent), no thermal pressure. A busy-polling
   kernel path would not look like this. (Fuel gauge garbage at boot —
   `InstantAmperage -5440 mA` at boot+1min — normalizes after boot.)
3. **(c) THE REAL SYMPTOM: the device WEDGES on untethered sleep entry** [V
   from the overnight incident + PMU state]:
   - 2h locked/untouched USB-attached → `kern.sleeptime = 0` (never
     attempts sleep on-cable; USB host connection suppresses it, not the
     polling — re-verified with zero polling during the window).
   - Unplugged 00:27 + locked → by morning the device was dead, back in
     pwnDFU. Evidence says WEDGE not PANIC: PMU `IOPMUBootErrorPanicCount=0`,
     DumpPanic harvested no panic log (breadcrumb + finishedThisBoot +
     finishedPMUFaultHandling only), and the PMU fault record
     `("rst","dbg_rst,reset_in_2","timeout,dblclick_timeout")` matches the
     morning button-reset, not a kernel panic. The device hung mid sleep
     transition, sat frozen overnight, and the button holds forced the PMU
     reset. "Deep sleep issues" = the phone freezes when left alone.
4. **Forced-sleep probe blocked by AMFI** [V]: `force_sleep` (dlsym'd
   IOPMLib → IOPMFindPowerManagement returns no port; then
   IOServiceOpen on IOPMrootDomain) fails `IOServiceOpen → 0xe00002e2
   (kIOReturnNotPermitted)` — the AMFI user-client entitlement gate.
   Kernel decode: `RootDomainUserClient::externalMethod` (selector 2 = the
   sleep command, routed via the handler whose log string is "IOPMRootDomain
   SleepSystem unserialization failure", root/local clients allowed);
   `RootDomainUserClient::start` sets `IOUserClientEntitlements` from
   `qword_FFFFFFF00AD99BE0` (chained-fixup slot, unreadable statically).
   The selector-2 route is validated — only the open gate blocks it.

**Next step (agreed direction): one boot-artifact kernel patch to bypass the
RootDomainUserClient open gate, then force the sleep attempt with the serial
capture attached** — that is the only way to observe the wedge point live
(the death only happens untethered; serial needs the cable). Panic-vs-wedge
is already decided (wedge); the patch buys the actual hang site in the trace.

### Consequence for the fix [V + I]

1. Static DT injection of `IOPMUBootLPMFWOK` is structurally impossible AND
   dishonest: the lookup targets the runtime AppleDialogSPMIPMU service (picked by
   runtime `IOPMUPrimary`), not a DT node; the `IOPMUBootLPMCtrl` requirement is an
   OSDictionary with nonzero lpm1/2/3, unrepresentable as a flat DT property.
2. Even if a runtime helper forced the properties (root helper through the
   driver's own setProperties override — the Apple-designed surface), it would
   claim FWOK=1 against a PMU whose LPM firmware never loaded → OLYHAL would
   drive display LPM transitions the coprocessor cannot service → the
   black-screen-during-sleep risk E09 v1 predicted. Do NOT fabricate.
3. Honest remaining paths, in order of cost:
   - Decode why the LPM images are zero: where setProperties' boot dictionary
     originates (ApplePMP/ApplePMPFirmware push chain, `_readBootKey` boot keys on
     the seaship PMU), and what gates `Platform supports LPEM: 0` in ApplePPM.
   - `has-lpem-fw-scc` / `IOPMUBootLPMFWSCC` and `seaship-su-boot`,
     `IOPMUBootReasonLPMSU`, `_resetLpemInRestoreMode` are the neighboring
     surfaces if the LPM-firmware load path is pursued.
   - Or accept deep sleep as a known limitation of the tethered boot (documented;
     matches the load-15-43-at-0%-CPU observation being chronic, not fatal).

---

## Symptom

The device does not reach deep sleep on the SEP-less Liter8 boot (Vinay: "deep sleep
issues"). Expected related effects: battery drain, warm device, load average with no
matching userspace CPU (the profile notes previously recorded load 129-295 at boot
settling to 15-43 with every process at 0.0% CPU — an unexplained observation that fits
a deep-sleep-blocked platform).

## Serial-log evidence [V] (Serialis session 2026-11-06_12-31-29, capture.raw)

Three repeating signatures, all in the display power pipeline:

```
AppleOLYHAL::deviceCheckLPEM: IOPMUBootLPMFWOK property not found     (repeated)
amfm: deepSleepLocked: port is not marked on                          (repeated)
AppleBluetoothModule::deepSleepVote: vote is already deasserted       (noise)
[IOSA][Boot] [MSR0] SleepState transition from SleepRequested to Awake
```

SleepState bouncing SleepRequested → Awake during boot = the system requests sleep and
bounces — consistent with a blocked quiesce, not a clean entry.

## The mechanism [V + I]

1. On stock iOS, iBoot validates the display's Low-Power Mode firmware (the MCU-side
   firmware that draws the clock/charging UI while the SoC sleeps — tap-to-wake, AOD
   path) and injects the device-tree property `IOPMUBootLPMFWOK` = "LPM firmware OK"
   when validation passes.
2. Our tethered boot never sets it: the property is absent from both the stock and
   patched device-tree binaries on the host side (byte-count = 0 for
   IOPMUBootLPMFWOK/LPMFW/LPEM in devicetree.n104ap.stock.bin — it is an iBoot-injected
   dynamic property, not a static DT entry), and AppleOLYHAL reports "property not
   found" repeatedly on device.
3. AppleOLYHAL (OLED display HAL) gates the display's low-power path on that property.
   Without it → `AppleAMFM deepSleepLocked: port is not marked on` — a display-pipe
   port is never marked powered, so deep sleep stays LOCKED platform-wide.
4. Net effect: the SoC never reaches deep sleep; the platform sits in a shallow power
   state.

## Separation from issue #16 [V]

Issue #16's delayed black-screen freeze is the SEP-update check
(`com.apple.SepUpdateTimer` → seputil → SEP mailbox conversation) — a different
subsystem. Both are "boot-chain can't verify coprocessor/firmware state" failures, but:

- Deep-sleep block: display LPM firmware path — present on our n104ap boots (verified
  in serial + DT), chronic, no crash.
- SEP-update freeze: fires hourly when the SepUpdateTimer job loads (community d421ap
  devices; bootout → 10h+ stable). Our boots do NOT register the job (launchctl print
  system/com.apple.SepUpdateTimer → "Could not find service", verified 2026-11-07)
  despite the cache referencing it — the job plist carries
  `_LimitLoadToDeviceTree: "hilo"`, a device-tree condition our boot evidently fails
  (exact match semantics undecoded). A d421/n104 board difference is possible but the
  job loading is the necessary condition.

## Fix direction (NOT implemented — one decode needed first)

The naive fix is injecting `IOPMUBootLPMFWOK` into the device tree at boot-artifact
build time (the same DT-flag mechanism as ephemeral-storage etc.). That is only honest
if the LPM firmware is actually functional on the patched chain — otherwise the display
could black out during sleep instead. The gate decode:

1. What iBoot's LPM-validation path checks before setting the property (patched iBoot
   vs stock: does the validation run and fail, or is it skipped?).
2. What the display does in LPM when the property is present but the firmware is
   broken (black screen during sleep risk).

Intermediate alternative: check whether the LPM firmware itself loads and runs (the
serial log's IOSA/MSR0 lines suggest the coprocessor is alive), and whether OLYHAL's
LPEM check has a non-fatal path.

## Context carried into the next session

- The main direct-push precedent is established (fdc6111, post-merge review fix).
- PR #35 is rebased onto main, retargeted, source-only, still draft.
- docs/aks-research/poolwalk.py + the isa-decode (low 40 bits = class, slide 0x8694000) remain the
  live-debug toolkit.
- Serial capture available: Serialis session 2026-11-06_12-31-29 (the boot analyzed
  here). A fresh capture during a sleep attempt would catch the exact failing
  transition.
