# Native SEP research checkpoint: iPhone 11 `24C101`

Target: `iPhone12,1` / `n104ap`, iOS 27.3.1 `24C101`, tethered usbliter8
boot. This is a research checkpoint, not a SEP support claim. The full device
chronology and artifact hashes are in [the initial SEP run](SEP_24C101_N104AP_2026-12-27.md)
and [the AKS start investigation](SEP_24C101_START_SKIP.md). The
[fork code comparison](../reviews/FORK_SEP_CODE_DIFF.md),
[A13 resolver port](../reviews/SEP_24C101_PORT.md), and
[userland gap review](../reviews/SEP_24C101_USERLAND_GAPS.md) provide the
implementation background.

## Verdict

**Native A13 SEP has not worked in any recorded boot.** The phone does boot
normally with the reviewed SEP-less `boot-jit --serial` control. The current
blocker is in the AKS client-start path required to retain access to the
provider workloop. We have localized where observed progress stops; we have
not proved the exact wait, identified its owner call stack, or obtained a
verified SEPOS request/reply. Feasibility remains open. A successful host
resolver, signed boot set, or early-boot log line is not live SEP evidence.

## Controlled results

| Experiment | Observed on this phone | What it establishes |
| --- | --- | --- |
| Initial `boot-sep` with SEP and then ordinary DeviceTree | Early-boot serial output stops; no lockdown. | DeviceTree selection alone does not recover the boot. The SEP trace timer appears on successful controls too, so it does not locate the failure. |
| AKS start call versus `externalMethod` shim, four cells | Both configurations retaining the stock start call stall. Both start-NOP configurations boot; the new-shim/NOP cell later hangs on an AKS keybag getter. | The early stall follows retaining the start call, independent of the tested shim. Skipping registration is not a SEP solution. |
| Calibrated post-call `BRK #0xA13` | It fires on the NOP control. With the stock call, it does not fire over the observed 136-second interval. | The stock-start run never reaches the immediately following instruction during observation. It does not identify the callee's internal wait. |
| Callsite entry `BRK #0xA14` | Expected panic fires. | The AKS client reaches the authenticated workloop callsite. |
| Client-site `tryCloseGate` and owner probes | Preflight returns `X0=0` (contended). A19 finds another owner thread. A1C and A1D exclude the stored workloop worker and provider queue worker, respectively, on separate boots. | Lock contention is measured at the callsite. The terminal probes replace the call, so none proves the stock call enters that lock's wait or identifies the owner call path. |
| A1E owner/current-process probe | Release build, focused exact-build test, independent 144-record replay and 19-artifact hash check pass. **No device boot.** | A diagnostic is available, but a PID alone will not identify the owner's kernel stack or fix registration. |

The stock-start call is the authenticated `BLRAA X8,X16` at clean raw
`0x214d960` / unslid `0xfffffff009151960`. Bounded vtable and constructor
analysis identifies its operation as provider-workloop event-source
registration. The reviewed boot plan NOPs that call. The before/after
breakpoint comparison and lock experiments are detailed in
[the AKS run note](SEP_24C101_START_SKIP.md).

## Code and evidence level

- The opt-in `fw get-boot --with-sep` workflow selects a `boot-sep` kernel
  plan and `normal-sep` DeviceTree for this exact build/board; it is off by
  default and cannot combine with `--tfp0`. The kernel plan preserves AKS
  client start and adds a guarded selector shim. See
  [`FirmwareCommands.swift`](../../Sources/Liter8CLI/FirmwareCommands.swift),
  [`KernelPlanResolvers.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift),
  [`KernelAKSSelector7PassthroughResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelAKSSelector7PassthroughResolver.swift),
  and [`DeviceTreePatcher.swift`](../../Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift).
- Research-only resolver plans add the start-skip discriminator and terminal
  A13/A14/A19/A1C/A1D/A1E markers. Their sites come from the clean image's
  semantic match and exact preimages; the terminal plans intentionally panic
  and do not complete client registration. See
  [`KernelSEPResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift)
  and [`KernelLiveSEPResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelLiveSEPResolverTests.swift).
- The earlier host port ran a release Swift suite (191 XCTest cases, 55
  private-fixture skips, no failures; 23 Swift Testing cases passed) and a
  Python workflow suite (91 cases, two skips, no failures). At this
  checkpoint, `swift build -c release` passed; the current
  `KernelLiveSEPResolverTests` release suite passed 13 tests with zero
  failures or skips; the exact-24C101 `normal-sep` DeviceTree release test
  passed one test with no skips; and the Python workflow suite passed 91
  tests with two skips and zero failures. A1E's independently replayed 144 records
  reproduced the complete 68,091,904-byte raw output. `make check` has
  **not** been run after the later diagnostic additions. Exact hashes and
  test names are in the [run note](SEP_24C101_START_SKIP.md).
- The selector shim's proposed `__KLD` padding extends beyond the inner
  section end in the measured image; loader retention remains unresolved.
  Its synthetic DER state came from the fork's A12 path, not a measured A13
  SEPOS reply. The present provisioning still carries SEP-less `ctkd`
  behavior. These are separate gates after the start-call blocker, not
  evidence that the SEP is already functioning.

## Current device and host state

The latest read-only lockdown query returned `iPhone12,1`, iOS `27.3.1`,
build `24C101`. The last A1D diagnostic panic was followed by a verified
normal control boot. No erase, restore, or provisioning was part of these
diagnostic boots. The active host `.ios2731/Ramdisk/` is again the verified
`boot-jit --serial` control: manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`,
all 19 artifact hashes checked. The unbooted A1E set is preserved privately
at `.ios2731/sep-research/Ramdisk.A1E.prepared-unbooted/`, manifest SHA-256
`5a135d985a463eb9ad00805f14e4564cac9a6eea47f9cc4430192dcfa842af04`.
Its separate research copy and replay receipt remain under ignored
`.ios2731/sep-research/`. A plain `fw boot` using the current work directory
would select the normal control, not A1E.

## Decision and next discriminator

Do not treat A1E as the SEP fix. It can identify the owner process only if
its same-boot current-thread PID matches the panic header; an owner in the
kernel process also needs the kernel-process special case. Even a valid PID
does not show which gate action holds the lock. Before spending another DFU
cycle, trace the exact `addEventSource`/`closeGate` path and the candidate
provider-gate actions in the 24C101 binary, then choose instrumentation that
distinguishes the holder's *call path* or retrieves its stack. A1E remains an
optional narrowing probe if process identity can discriminate those paths.

After a registration fix is demonstrated, validate stock AKS calls and real
SEPOS responses separately, then passcode/Data Protection and userland
CryptoTokenKit. Until those device results exist, report this work as an
experimental resolver and a measured AKS start blocker, not native SEP
support.
