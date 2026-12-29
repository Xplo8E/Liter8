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
normally with the reviewed SEP-less `boot-jit --serial` control. The initial
blocker is the stock AKS client-start call. A one-word endpoint-wait poll
lets the call return and advances a non-terminal SEP boot to `SpringBoard`,
but repeated `no sks endpoint to send to` errors culminate in
`"Failed to initialize SEP"` panic. A terminal A20 boot directly captured
the provider-gate action at the instruction that would select the unlimited
SKS endpoint wait. A22/A23 then found no normal `0xfd` Discovery route or
mode-4 transition before the panic, despite Booter's IMG4 acknowledgement.
The serial also lacks the separate `SEP/OS is alive` milestone. The active
SEP plan stubs the manager boot-timeout callback, so a failed-ready report
can be hidden; that stub does not produce the missing advertisement.
In the later verified control boot, a direct read of live
`/chosen/boot-manifest-hash` matched the saved IM4M SHA-384 and was
nonzero, while the Serialis segment still had IMG4 ACK without alive or
`0xfd`. This rules out a zero live DeviceTree hash for that control
boot, but does not reveal SEP's internal wait or cached record.
A bounded ROM trace now identifies command 2 at `0xa7a8 -> 0xb860`
as the first explicit no-timeout wait found after the ACK. It can use
the first 32 bytes of a parsed 48-byte `DGST` or zeros, depending on
uncaptured validity and policy flags. The saved and fresh ticket `sepi`
`DGST` values are byte-identical. No runtime ROM PC, selected input,
or command busy bit was captured, so command 2 is a candidate, not the
demonstrated cause. [Instruction trace](SEP_24C101_START_SKIP.md#post-ack-dgst-command-2-input-bounded-rom-trace).
The A22/A23 research set inherited the SEP-less control DeviceTree rather
than the fork's `normal-sep` variant. The old-ticket corrected set is
host-verified but unbooted. A later fully re-signed post-iBEC attempt with
that corrected DT was rejected by iBEC before kernel start, so its effect on
early SEP messaging remains unproved.
Four archived pwnDFU sessions each reported a distinct SEP nonce, none of
which matches the reused restore ticket. This makes stale signing a
concrete candidate, but no SEP rejection or A22/A23 live nonce is recorded.
A new A22/A23 boot used a freshly minted ticket bound to both post-iBEC
nonces **for uploaded `rsep` `SEP.img4` alone**. It still showed no normal
`0xfd` route or `SEP/OS is alive`, then panicked on missing SKS. The
verified SEP-less control was restored. This did not refresh the distinct
boot-time Preboot `sepi` image.
The recovered control serial also logs `SEP booting`, `SEP accepted IMG4`,
and the AP trace timer without `SEP/OS is alive`; its two `mapper-sep` DART
errors match the failed A22/A23 segments. These shared lines cannot locate
the live-SEP failure. The XS fork's optional fresh-ticket path signs the
remaining IMG4 members too, but its later nonce checks cover AP nonce only.
An IM4P digest audit found both saved and fresh tickets match the twelve
unmodified firmware members, including `rsep`; the patched iBEC, DeviceTree,
TXM and kernelcache differ from stock digests in both tickets. There is no
host evidence that the new ticket named the wrong SEP payload.
The isolated corrected `normal-sep` A22/A23 set passed a host preflight:
all 15 post-iBEC IMG4 members round-trip byte-for-byte with the saved
ticket. Its live follow-up retained the old-ticket iBEC, freshly signed
those 15 members for both post-iBEC nonces, and checked nonce stability.
iBEC printed `Device Tree image not valid`; there was no kernel output or
A22/A23 hit. The control was restored and target-scoped lockdown passed.
The exact failed IMG4 check and whether the changed DT IM4P, new IM4M,
or old-ticket iBEC caused it remain unproved.
An isolated follow-up now reproduces the XS ordering: it will mint in iBSS,
sign iBEC before upload, re-mint unsent members if either nonce rotates, and
retain the original A22/A23 DeviceTree that previously reached the kernel.
Host preflight and old-ticket offline signing passed. The operator-directed
boot got past iBEC's DT rejection and reached the kernel; it then panicked
when `seputil` could not open Preboot `sep-firmware.img4`. The missing
directory name exactly equals SHA-384 of the fresh IM4M. The earlier
SEP-only fresh-ticket serial and the verified control instead reference the
saved IM4M's SHA-384 directory. This directly explains the new early
`seputil` failure; it does not explain the earlier missing `0xfd` route,
because that earlier run reached `SEP accepted IMG4`. The control is again
restored and target-scoped lockdown passed.
A separate read-only Preboot check confirmed that the saved-ticket directory
already contains the exact 24C101 `sepi` IMG4 signed with the saved ticket;
the fresh-ticket directory is absent. An older archived provisioning copy
with another SEP payload and IM4M is **not** the file currently at the
saved-ticket path. Its mismatch is not evidence for the earlier missing
`0xfd`; the exact file bytes at the time of that boot were not captured.
A direct fresh-`sepi` generic-firmware upload also failed to preload it.
The full chain and `sepi` were signed to both live nonces, which stayed
stable after iBEC. The kernel reached `init_data_protection`, which again
found no `sep-firmware.img4` in the fresh IM4M-hash Preboot directory and
panicked before Booter acceptance. The verified SEP-less control boot was
restored and reached `backboardd` and `lockdownd` without panic. This
disproves that generic `firmware` upload alone bypasses the missing file;
it does not test why the earlier saved-path boot lacked `0xfd`.
A guarded recovery `bootx` candidate then changed one iBEC branch to call
the `sepi` preload routine on `/boot/sep-firmware` and uploaded fresh
`sepi` through `rsepfirmware`. Host commands exited 0, but `seputil` still
tried the missing fresh-ticket Preboot file and panicked before IMG4
acceptance. Exact `seputil` branching proves that `sepfw-loaded` was absent
or zero in that boot. The control boot was restored. This one-branch
candidate also does not resolve the original post-IMG4 silence.
The exact iBEC control flow now shows that a nonzero return from the
redirected recovery call would take the `bootx` error path before
DeviceTree or kernel. **Inference:** if the modified iBEC executed, the
observed kernel start means the `sepi` loader returned zero. Its success
globals and the eventual kernel-visible `sepfw-loaded` value were not
captured, so apparent loader success is not proof of a usable preload.
The staged iBEC contains the intended patched BL. Corrected iBoot
disassembly shows that the loader's success path stores a selected payload
size, which it does not explicitly require to be nonzero. A zero size would
make the later two-global check fail despite a zero loader return. The
source and runtime value of that size remain under investigation. The
failed ideas and their corrections are recorded in the
[decision ledger](SEP_24C101_START_SKIP.md#decision-ledger-after-the-two-fresh-sepi-boots).
The original and `normal-sep` A22/A23 DeviceTrees differ structurally only
by removing `/product/boot-ios-diagnostics`. The clean kernel has no direct
literal reference to that property, so the unbooted corrected-DT set has
no identified early-SEP mechanism yet. A host search cannot exclude an
indirect or userland reader.
The stock client's exact sleeping PC and the reason no SKS endpoint is
published remain unproved; there is no verified SEPOS
request/reply. Feasibility remains
open; the poll is a research discriminator, not a usable SEP fix.
A manager receive logger built from the device-tested A22/A23 kernel was
booted. It panicked in `seputil` at its first synchronous serial call with
`Console I/O from interrupt-disabled context`, before IMG4 acceptance.
The panic stack maps directly to the injected logger call; the test design
missed the callback's interrupt context and produced no mailbox measurement.
The verified control boot was restored and reached initial userspace.
The post-ACK receive state and the reason for missing `0xfd` remain unproved.

## Controlled results

| Experiment | Observed on this phone | What it establishes |
| --- | --- | --- |
| Initial `boot-sep` with SEP and then ordinary DeviceTree | Early-boot serial output stops; no lockdown. | DeviceTree selection alone does not recover the boot. The SEP trace timer appears on successful controls too, so it does not locate the failure. |
| AKS start call versus `externalMethod` shim, four cells | Both configurations retaining the stock start call stall. Both start-NOP configurations boot; the new-shim/NOP cell later hangs on an AKS keybag getter. | The early stall follows retaining the start call, independent of the tested shim. Skipping registration is not a SEP solution. |
| Calibrated post-call `BRK #0xA13` | It fires on the NOP control. With the stock call, it does not fire over the observed 136-second interval. | The stock-start run never reaches the immediately following instruction during observation. It does not identify the callee's internal wait. |
| Callsite entry `BRK #0xA14` | Expected panic fires. | The AKS client reaches the authenticated workloop callsite. |
| Client-site `tryCloseGate` and owner probes | Preflight returns `X0=0` (contended). A19 finds another owner thread. A1C and A1D exclude the stored workloop worker and provider queue worker, respectively, on separate boots. | Lock contention is measured at the callsite. The terminal probes replace the call, so none proves the stock call enters that lock's wait or identifies the owner call path. |
| A1E owner/current-process probe | Release build, focused exact-build test, independent 144-record replay and 19-artifact hash check pass. **No device boot.** | A diagnostic is available, but a PID alone will not identify the owner's kernel stack or fix registration. |
| Endpoint poll plus calibrated A13 | A13 fires after the retained stock `BLRAA`; the unmodified stock-start A13 run never reached it. | The one-word change permits `addEventSource` to return in this boot. It strongly implicates the gate-held endpoint wait without proving the owner stack. |
| Non-terminal live-SEP endpoint poll | Serial reaches `tzinit`, `backboardd`, and `SpringBoard`, then logs repeated missing SKS endpoint errors and panics at `AppleKeyStore.cpp:3296`. | Polling clears the early stall but does not yield a usable endpoint or SEPOS reply. |
| Provider wait-entry `BRK #0xA20` | The designed panic fires on PID 0 tid 132 at raw `0x2176d30`; the stack includes the lazy SKS accessor, send/reply, provider action, and `runAction`. | The provider-gate action reaches the instruction immediately before the unlimited service wait. It identifies the owner call path without observing the stock client's sleeping PC. |
| Discovery name `BRK #0xA21` | The verified 199-record set booted with SEP enabled. `SEP accepted IMG4` and the trace timer appeared, but A21 did not fire before 107 endpoint-initialization failures and the `Failed to initialize SEP` panic. | No opcode-0 name advertisement passed Discovery's message, gate, and type checks during this boot. The absence does not distinguish missing mailbox input from earlier routing or queueing failure. |
| Mailbox route `BRK #0xA22/#0xA23` | The 202-record set booted with SEP enabled. Neither trap fired; `SEP accepted IMG4`, the trace timer, and `SpringBoard` appeared before 89 endpoint-initialization failures and the missing-SKS panic. | No `0xff/0xff` mode-4 switch or normally routed `0xfd` word reached these exact sites before panic. This does not prove whether SEPOS sent a message that failed earlier in transport. |
| XS artifact comparison and corrected DeviceTree | Host inspection found that A21/A22 and the earlier inspected live-SEP research sets retained the control `DeviceTree.img4` with `boot-ios-diagnostics`; the exact-build `normal-sep` IM4P omits it. A new A22/A23 set with only this DeviceTree correction passes all 19 artifact hashes. **Not device-booted.** | The tested artifact diverged from the fork's `normal-sep` composition. The fork documents a later BAA effect, not a demonstrated cause for the missing early `0xfd` message. |
| Fresh SEP ticket with original A22/A23 DeviceTree | A current pwnDFU query found both AP and SEP nonces different from the saved ticket. After iBEC, Apple TSS issued a ticket verified against those live nonces and `rsep`; only `SEP.img4` was re-signed. Pre-bootx nonces were stable. Serial still had no A22/A23 or `SEP/OS is alive`; 121 endpoint failures and 120 missing-SKS errors preceded the SEP panic. The normal control was restored and target-scoped lockdown passed. | A stale SEP IMG4 ticket alone is insufficient to explain the absent `0xfd` in this configuration. This does not test a fully fresh-signed chain or the corrected `normal-sep` DeviceTree. |
| Fresh 15-member post-iBEC chain plus corrected `normal-sep` DeviceTree | Host signing and nonce checks passed. iBEC logged `Device Tree image not valid` before any kernel output. The verified control boot and target-scoped lockdown succeeded afterward. | The trial did not reach the `0xfd` question. iBEC's `rdtr` validation call returned nonzero; the failed check and which changed input caused it are unproved. |
| Pre-iBEC fresh-ticket chain plus original A22/A23 DeviceTree | All 16 IMG4 members were fresh-signed in iBSS; both nonces stayed stable after iBEC. The kernel ran without the DT rejection. `seputil` then logged ENOENT for `sep-firmware.img4` under the fresh ticket's SHA-384 Preboot directory and exited with status 5, triggering a panic before A22/A23 or `SEP accepted IMG4`. The verified control boot and target-scoped lockdown succeeded afterward. | The new early blocker is a ticket-derived Preboot path with no SEP file. It prevents this fully fresh chain from testing `0xfd`. Whether the corrected DT or fresh iBEC cleared the prior DT rejection is still not isolated. |
| Fresh `sepi` via iBoot generic `firmware` | The exact 24C101 `sepi` and all 16 chain members used a fresh live-nonce ticket. `bootx` reached `seputil`, which again found no `sep-firmware.img4` under the fresh ticket hash and panicked before `SEP accepted IMG4`. The verified control boot then reached `backboardd` and `lockdownd` without panic. | Generic upload alone did not supply a usable iBoot preload. It cannot answer the earlier post-IMG4 `0xfd` gap. |
| Fresh `sepi` via one-BL recovery iBEC preload call | A guarded iBEC change redirected the `/boot/sep-firmware` call to the `sepi` preload routine; the fresh `sepi` upload and `bootx` host commands exited 0. `seputil` nevertheless opened the absent fresh-ticket Preboot file and panicked. The verified control boot succeeded afterward. | The kernel did not see `sepfw-loaded`; this one-BL route was insufficient. The test stopped before the original `0xfd` question. |
| Manager receive serial logger | The guarded A22/A23 kernel booted, but the first injected logger call panicked with `Console I/O from interrupt-disabled context` in `seputil`, before `SEP accepted IMG4`. Its panic LR maps to the injected `BL`. The verified control boot again reached initial userspace. | The callback cannot use synchronous serial I/O. No post-ACK mailbox state was captured; the missing `0xfd` cause remains open. |

The stock-start call is the authenticated `BLRAA X8,X16` at clean raw
`0x214d960` / unslid `0xfffffff009151960`. Bounded vtable and constructor
analysis identifies its operation as provider-workloop event-source
registration. The reviewed boot plan NOPs that call. The before/after
breakpoint comparison and lock experiments are detailed in
[the AKS run note](SEP_24C101_START_SKIP.md).

Further host-only Kuna tracing confirms the static path through the workloop
control gate's `runCommand`/`runAction` to `closeGate`. A failed atomic acquire
branches to a lock wait helper at raw `0x3971f30..0x3971f3c`. The client call
also has a pre-dispatch policy branch and a possible disabled-gate sleep.
In the candidate provider type-5 send/reply route, both identified response
sleeps clear the lock owner and recursion fields before sleep and restore them
afterward. This does not identify the owner seen by A19/A1C/A1D or prove the
unmodified client enters the `closeGate` wait. Exact instructions and ABI are
in the AKS run note. An endpoint callback also reaches a provider gate
Mach send action. Its send options bypass the ordinary full-queue wait;
execution of this callback at the stall and any other wait remain unproved.
The strongest causal candidate is a different provider action's lazy SKS
endpoint lookup: if provider+`0x160` is null, it waits for
`"sep-endpoint,sks"` with unlimited timeout while the provider gate remains
held. The stock serial capture reports `/chosen/sepfw-load-at-boot = 0x1`,
which supports one readiness condition. The poll experiment shows that
bounding this wait lets the client call return, while the endpoint remains
unavailable to later calls. A20 captures the provider action's stack at
the wait argument, so the owner path is now observed. The unmodified stock
call's exact sleeping PC is still unobserved.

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
  A13/A14/A19/A1C/A1D/A1E/A20 markers. Their sites come from the clean image's
  semantic match and exact preimages; the terminal plans intentionally panic
  and do not complete client registration. See
  [`KernelSEPResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift)
  and [`KernelLiveSEPResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelLiveSEPResolverTests.swift).
- A new opt-in, exact-24C101 research record changes the lazy SKS endpoint
  wait argument from `-1` to `0`. The JIT stock-start plan combines it with
  calibrated A13, and the live-SEP plan carries the same one-word candidate.
  Both plans now have host-verified 19-artifact research sets and one device
  test each. Neither remains in the active control.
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
- The endpoint-wait candidate's focused release test passed with Xcode's
  `xcrun swift`: 1 test, 0 failures. It checks the exact input guard,
  one-word delta, preserved stock AKS call, and calibrated A13 marker.
  After changing the resolver to locate the instruction by a unique code
  sequence and `"sep-endpoint,sks"` xref, the same test passed again.
  Independent replay verified all 136 candidate records and the signed
  IMG4's one-byte delta against the stalled A13 control.
  A device A13 trap confirmed return from the stock start call. The
  non-terminal SEP poll boot reached `SpringBoard` but panicked after 82
  endpoint-initialization failures. The full chronology and private hashes
  are in the AKS run note.
- The A20 wait-entry trap uses the same exact-firmware semantic site and
  preserves the stock client call and calibrated A13. Both focused release
  tests passed. Independent replay verified its 136 records, four-byte
  signed-payload delta, byte-identical ticket, and 19-artifact isolated set.
  A device boot captured the provider action stack at the wait argument;
  exact addresses and private segment hash are in the AKS run note.
- The A21 discovery-name trap is an opt-in overlay on the tested diagnostic
  poll. Its exact-firmware test passed with the clean fixture, and the
  signed, ticket-bearing 19-artifact set differs from the prior poll boot
  only in the four trap bytes. The device boot did not hit the trap before
  the ordinary missing-SKS panic. The immutable serial segment and counts
  are recorded in the AKS run note.
- The A22/A23 opt-in mailbox route probe is a four-word terminal overlay on
  the same diagnostic poll. Its exact-firmware focused release test,
  independent replay, and signed 19-artifact set passed. Neither branch
  trapped on the device before the ordinary missing-SKS panic. This moves
  the observed boundary before Discovery selection without identifying
  whether SEPOS generated a runtime advertisement.
- The selector shim's proposed `__KLD` padding extends beyond the inner
  section end in the measured image; loader retention remains unresolved.
  Its synthetic DER state came from the fork's A12 path, not a measured A13
  SEPOS reply. The present provisioning still carries SEP-less `ctkd`
  behavior. These are separate gates after the start-call blocker, not
  evidence that the SEP is already functioning.

## Current device and host state

The A21 and A22/A23 device boots ended in the missing-SKS SEP panic without
hitting their terminal traps. After each user-directed pwnDFU transition, the
verified control boot recovered the phone. The latest target-scoped lockdown
reports `iPhone12,1`, iOS `27.3.1`, build `24C101`, `Activated`. Its private
recovery serial segment contains `backboardd` and `lockdownd` and no panic.
No erase, restore, or provisioning was part of these diagnostic boots. The
active host `.ios2731/Ramdisk/` is the verified
`boot-jit --serial` control: manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`,
all 19 artifact hashes checked. The unbooted A1E set is preserved privately
at `.ios2731/sep-research/Ramdisk.A1E.prepared-unbooted/`, manifest SHA-256
`5a135d985a463eb9ad00805f14e4564cac9a6eea47f9cc4430192dcfa842af04`.
Its separate research copy and replay receipt remain under ignored
`.ios2731/sep-research/`. A plain `fw boot` using the current work directory
would select the normal control, not A1E.
The device-tested endpoint-poll plus A13 research set is isolated at
`.ios2731/sep-research/Ramdisk.jit-aks-start-endpoint-poll-return-trap.research/`;
all 19 artifacts match manifest SHA-256
`18e46f0f3630408d6fefda89379ec7a8e81459523584422176ae21d7c3371e16`.
The device-tested live-SEP endpoint-poll set is isolated at
`.ios2731/sep-research/Ramdisk.boot-sep-endpoint-poll.normal-dt.research/`,
manifest SHA-256
`b985872d04967c30238984721a2b2c7221c08ecc51bc03a3e40adc73c0ca4ddd`.
The device-tested A20 set is isolated at
`.ios2731/sep-research/Ramdisk.jit-aks-start-endpoint-wait-entry-trap.research/`,
manifest SHA-256
`0f41bec2b0a5b1326a2b9ef6332d712e7e78281af80533e2647ccec013be2d43`.
The device-tested A21 discovery-name set is isolated at
`.ios2731/sep-research/Ramdisk.boot-sep-endpoint-poll-discovery-name-trap.normal-dt.research/`,
manifest SHA-256
`434d0d3c85b5a296743cf2a18765d444cb61835fb69520089bc59bb9fe305293`.
The staged copy is separately preserved at
`.ios2731/sep-research/Ramdisk.A21.device-tested/`. The device-tested
A22/A23 mailbox route set is isolated at
`.ios2731/sep-research/Ramdisk.boot-sep-endpoint-poll-mailbox-routing-traps.normal-dt.research/`,
manifest SHA-256
`0cc6c90eb3a7d27146baa66fa0570dfe8bd18b1ff555b853d298f759a5a95c1a`.
Its staged copy is preserved at
`.ios2731/sep-research/Ramdisk.A22-A23.device-tested/`. None of these sets
remains in the active host control. The exact raw, IMG4, ticket, runtime,
and control-recovery checks are in the AKS run note.

At the latest operator-supplied pwnDFU handoff, both live AP and SEP nonces
again differed from the saved ticket. The prepared corrected-`normal-sep`
A22/A23 set still embeds that ticket, so it was **not booted**: that run
would not isolate the DeviceTree change. The unchanged 19-member control
passed manifest/hash preflight and `fw boot` exited 0. A 240,327-byte
Serialis snapshot read from the raw file contained one IMG4 ACK,
`BSD root:`, `backboardd`, and `lockdownd`, but no SEPOS-alive or `0xfd`
marker and no panic in that segment. Normal-mode lockdown then reported
`iPhone12,1` / `27.3.1` / `24C101`. The private capture and its hashes
are recorded in the [AKS run note](SEP_24C101_START_SKIP.md#corrected-devicetree-boot-declined-on-live-nonce-mismatch-control-recovered).

## Decision and next discriminator

Do not boot A1E: A20 has already captured PID 0 and the provider action
stack. The host trace does not support a type-5 response-wait or generic
gate bypass patch. The one-word
poll is now **disproved as a usable SEP fix** by repeated no-endpoint errors
and a later panic, despite returning from the start call. The SEP endpoint
publisher's static path begins with a SEP
message-`0xfd` advertisement received by `AppleSEPDiscovery`, followed by
nub creation, attachment and registration. No positive advertisement or
successful SKS publication has been observed at runtime. Determine why
`sep-endpoint,sks` is absent after SEP IMG4 acceptance and whether any
publication prerequisite needs the provider gate. The AP's post-IMG4
bootstrap path reaches its trace timer, which does not prove SEPOS readiness.
The Booter `SEP accepted IMG4` line is an opcode `0x6a` acknowledgement from
a `0xff` mailbox word. It proves that normal non-4 manager routing, Booter
queueing, and Booter callback execution worked for that word. It is not a
runtime discovery advertisement. A21 tested the first opcode-0 name
advertisement and did not fire before the panic. Host tracing of the incoming
mailbox dispatcher now places several possible stop points before A21:
read failure, state-4 diversion to a Booter hex logger, absent Discovery
endpoint, a full 32-slot queue, or a disabled endpoint. A22/A23 did not
observe a mode-4 transition or normally routed `0xfd` word before the panic,
so the later Discovery queue and workloop checks are not the immediate
observed stop in that boot. The serial shows SEP status 1/2, accepted Tz0,
`SEP booting`, accepted IMG4, then the AP trace timer; these are boot-protocol
milestones, not runtime SEPOS readiness. Host tracing shows a distinct EP0
opcode `0x15` path that marks `SEP/OS is alive` and advances manager state
5/6 to 7/8. That log is absent from the A22/A23 segment. The dispatcher
does not require state 7/8 to route `0xfd`, so the missing readiness event
is a bounded candidate, not a proved prerequisite or firmware cause. The
active `didTimeout` stub hides the manager's state-5/6 boot-timeout failure
path; it does not prevent a normally delivered `0xfd` from routing. No
production patch is justified until an upstream boot/transport condition
is positively identified. Any correct change must preserve endpoint
acquisition while avoiding the gate-held unlimited wait. The stock client's
exact sleeping PC remains
unobserved; the owner path is captured by A20.

The XS comparison found no recorded fork mailbox trace to use as a live
baseline. Its optional fresh-ticket path and the corrected `normal-sep`
DeviceTree are concrete differences, but the full fresh chain now has a
separate ticket-hash Preboot blocker. Do not repeat that boot unchanged or
copy its `rsep` IMG4 into the missing on-disk `sepi` path. The saved 24C101 ticket
matches the restore's SEP nonce and both SEP payload digests. Four saved
Dec 27 pwnDFU `SNON` values are all different from that ticket and from
each other; their AP `NONC` values differ too. The first query immediately
preceded a live-SEP upload whose `SEP.img4` is byte-identical to A22/A23's.
This establishes stale signing for that observed session, but not the
exact failure inside SEP or A22/A23's unsaved nonce. The current live
nonce comparison also differed from the saved ticket. A fresh ticket bound
to the post-iBEC AP and SEP nonces and embedded only in SEP.img4 did not
produce an A23 hit or SEPOS-alive message before the next panic. The
verified control boot succeeded afterward. The isolated corrected
A22/A23 DeviceTree set is
`.ios2731/sep-research/Ramdisk.A22-A23.correct-normal-sep.unbooted/`
(manifest SHA-256
`964f6fba162bdcff2ca0604c1ee6dbd1e7ad688ffe13ff85694be11cd20fecff`).
It still embeds the saved ticket and has not been booted. The combined
post-iBEC fresh signing plus corrected-DeviceTree attempt was rejected by
iBEC before the kernel. It does not isolate either variable. The later
pre-iBEC signing probe with the original DeviceTree passed iBEC and reached
the kernel, then stopped at the ticket-derived Preboot `sepi` file path. It
does not isolate the prior DT rejection or test the missing `0xfd` route.
The exact evidence and limits are in
[the AKS run note](SEP_24C101_START_SKIP.md).

A subsequent host trace narrowed the post-IMG4 boundary without touching
the phone. The A22/A23 kernel leaves the EP0 controller byte-identical to
stock and changes the manager receive callback only at A22/A23. The normal
boot manager constructor initializes the EP0 wake flag so an initial
`0x15` reaches the EP0 controller; the observed power-state transition and
bootstrap imply the OS-active action would log `SEP/OS is alive` if that
message were delivered in the expected state. No A22/A23 hit, no alive log,
and the Booter IMG4 ACK together place the missing runtime messages after
boot-protocol acceptance and before an observed AP runtime dispatch. The
Booter ACK/shmbuf-wait path does not tear down the receive callback. The
stock power-notification callback's skipped helper has a zero work count,
so that entry stub is not an explanation. These are bounded host and serial
findings; the exact SEP execution versus post-ACK transport failure remains
unproved. The instruction-level trace is in
`.ios2731/sep-research/sep-live-boundary-24C101/README.md`.

Exact-firmware `seputil` and kernel disassembly now trace
`init_data_protection` → `lookupPathForPersonalizedData(5)` → Preboot
`sep-firmware.img4` read → `IOConnectCallMethod` selector 6 →
`AppleSEPUserClient::DispatchUserClientLoadFirmware` →
`AppleSEPManager::setFirmwareBytes` → `_copyInData` and Booter. Selector 6
maps to the load method in the clean kernel's 24-byte dispatch table at raw
`0xeee918`. The earlier fresh `rsep` upload did not test a fresh runtime
`sepi`; the fully fresh chain stopped because its new ticket-hash Preboot
directory lacked `sepi`. Stale runtime signing is a stronger candidate, but
no SEP rejection or A22/A23 live nonce proves it. A useful device test must
make fresh `sepi` available to that early task within the same
nonce-preserving boot. No device action was taken for this host trace.
The iBoot `rsepfirmware` handler and `sepi` preload setup are separate
paths, and the A22/A23 kernel used the descriptor path. Forcing
`sepfw-loaded` is not a validated substitute for supplying fresh `sepi`.
The generic `firmware` upload did not alter this behavior. Exact iBEC
disassembly shows the `sepfw-path` default registration at raw
`0x5608..5620` names `/usr/standalone/firmware/sep-firmware.img4`, but only
the on-disk boot function at `0x1838` reads that property at `0x1900..1920`
and calls the `sepi` preload setup at `0x1a50`. Recovery `bootx` instead
enters at `0x5dd8` and handles `/boot/iboot_firmware` at `0x6174`,
`/boot/sep-firmware` at `0x61a4`, and `/boot/kernelcache` at `0x6264`.
It has no direct call to the preload helper. The isolated two-instruction
`sepfw-path` candidate was **not booted** and is disabled as an invalid
recovery-boot fix. The later one-BL recovery candidate reached the kernel
but still produced no `sepfw-loaded` value visible to `seputil`. Its
loader-return, state export, and DeviceTree handoff need a direct runtime
capture before treating that route as a fix.

The subsequent single-site iBEC probe replaced only the `sepfw-loaded`
setter call at raw `0xc9f14` with a terminal BRK, in addition to the
recovery redirect at `0x61bc`. It reached the kernel without an iBoot
panic, then `seputil` again failed to open the exact new ticket-hash
Preboot `sep-firmware.img4` path and exited with status 5. Thus the
setter was not reached in this boot. The preceding two-branch iBoot probe
had ended in an iBoot panic but did not identify which branch fired.
The next one-site probe trapped only the *positive* preload-global arm at
raw `0x2ae64`. It did not fire; the kernel again reached the fresh
ticket-hash Preboot ENOENT and `seputil` panic. Combined with the prior
two-arm trap, this supports the zero branch from `sub_c9e10` at
`0x2ae5c..2ae60`: the pointer at `0x2878d0` or size at `0x2878f0`
was zero when the builder ran. The exact zero field and cause remain
unproved. Host branch tracing disproved a tempting cleanup explanation:
both recovery paths build the DeviceTree before their `sub_2ba04`
cleanup, and the only other cleanup call is on a loader error path.
These are pre-IMG4 failures, so they do not explain the earlier missing
runtime `0xfd` message.

Host review found that those fresh-`sepi` probes sent `sepi` through
`rsepfirmware` and omitted the ordinary fresh `rsep` carrier. A guarded
follow-up restored the freshly signed `SEP.img4` (`rsep`) upload with the
same one-BL recovery redirect, but still reached the new ticket-hash
Preboot ENOENT and `seputil` panic before `SEP accepted IMG4`. Thus the
carrier omission was real, but correcting it alone was insufficient.
The source `rsep` and `sepi` IM4Ps have identical encrypted payloads and
only a four-byte type-tag difference. The deeper verifier outcome and
actual preload-global values remain unmeasured.
The kernel's `sepfw-loaded` path constructs `AppleSEPFirmware` from a
descriptor obtained through `AppleA7IOPNub`; the stock `rsepfirmware`
handler does not directly populate the iBoot `sepi` preload globals.
Forcing that DeviceTree property without valid backing bytes is not a
supported fix. Recovery's one-BL `sub_cac70` redirect also lacks the
file-backed descriptor and fuller wrapper used by the on-disk
`sepfw-path` boot route.

The tail of the *preceding* `.ios2731/Ramdisk` control boot was also
captured: after initial userspace boot, SEP endpoint `0x78617273` timed
out and `AppleSEPManager::_setPowerState` panicked on
`nullptr != xartSEPSlaveEP()`. Earlier control snapshots were taken before
this later failure and should not be read as long-term SEP stability.
The current recovery control again reached early boot and `SEP accepted
IMG4`; it has not shown `SEP/OS is alive` at the current checkpoint.
Further host tracing resolves the expected n104ap processor to
`AppleA7IOPV4` and places an MMIO `0x810c` pending-bit check before the
manager can see any post-ACK `0x15` or `0xfd` word. The tested kernel did
not change that V4 read path. No post-ACK status, return value, or raw word
has been captured, so this identifies a direct measurement point, not the
cause of SEPOS silence. The precise V4 call ABI and instruction offsets
are in [the AKS run note](SEP_24C101_START_SKIP.md).
The first callback logger probe failed before the IMG4 ACK: synchronous
serial output from interrupt-disabled context panicked in `seputil`. Its
control boot subsequently reached initial userspace. The replacement A24
post-ACK read trap reached `SEP accepted IMG4` and the same later `seputil`
panic, but did not trap. This leaves no captured qualifying post-ACK
read return; it does not prove no callback or SEP execution failure. The
host control set was restored, and the phone-side control boot then
reached initial userspace with `backboardd` and `lockdownd` and no
panic in its 247,142-byte Serialis snapshot (SHA-256
`44ab06246e3301d6827a08874791af2ee48aafba43b47d47cb7d9374555987ee`).
A25v2 subsequently booted and fired its intended `BRK #0xA26` after
the IMG4 ACK. The saved registers showed a valid V4 path, manager
state 5, power 2, Booter status `0x65`, `OUTBOX_CTRL=0x00025501`
with **no V4 pending bits**, and a zero V4 read-lock word at the
ten-second timer instant. This weakens a persistent AP outbox backlog
or lock hold as the missing-message cause; it does not prove SEPOS
never executed or identify a nonce failure. The subsequent verified
control boot reached initial userspace with no panic in its 228,336-byte
Serialis snapshot (SHA-256
`f8baa602f1ec04a202fe325cc677ac1f2ce68e38f63cdd7e02491cd11ff2a0b5`).
Booter sends opcode `0x06`
and the `0xfe` shared-buffer descriptor before the `0x6a` ACK. That ACK
only clears its wait flag; the AP does not check SEP nonce or SEPOS-alive
before returning success. It cannot establish SEP-side execution or rule
out a stale runtime `sepi` ticket. The control boot after the logger panic
was already completed and directly captured in Serialis at offset
`8647926` (197,472 bytes, SHA-256
`c025489bfef020b4be327edf38841037d6ef7b252f439aefe166a0098f7c4795`).
It reached `backboardd` and `lockdownd` without a panic in that snapshot.
The later pwnDFU reply referred to this already completed recovery: a
fresh `irecovery -q` could not connect and USB showed a normal-mode
iPhone, so no repeat control boot was run then. A24 and A25v2 were
subsequently booted with separate phone-side control recoveries as
recorded above.
An additional exact iBEC trace initially blamed the failed recovery
one-BL preload redirect on missing `X27`. That attribution was later
corrected: `sub_cac70` sets `X27` itself at raw `0xcbab0`. The redirect
still has the wrong input ABI because recovery passes a property name
where the callee expects an on-disk file path. The prior zero/absent
`sepfw-loaded` result disproves that particular patch, not the stock
wrapper or fresh `sepi` delivery.
The private probe scripts now have a byte-identical tracked source snapshot
with per-probe outcomes in
[`research/sep-24c101-probes/`](../../research/sep-24c101-probes/README.md).
Further stock iBEC tracing found that `rsepfirmware` builds a descriptor
exported as `uStuff`, while the `SEPFW` handoff uses separate pointer and
size globals. The clean kernel looks up both names separately. This rules
out treating a fresh `rsep` upload as a safe one-site `SEPFW` alias; it
does not identify why the saved-Preboot boot lacked alive or `0xfd`.
The clean iBEC command table also separates generic `firmware` from
`rsepfirmware`; its direct-call graph reaches the `SEPFW` writer only
through the on-disk boot wrapper, not recovery `bootx`. No stock
recovery command that publishes a genuine `SEPFW` descriptor has been
identified. This is a bounded host result, with an indirect callback
possibility still open. The generic upload's device result was negative.
The recovery one-BL preload branch is closed for now; it is not a
boot-ready fix. A direct next test would have to supply a live-nonce
`sepi` to the proven `seputil` selector-6 load in the same boot. A
RAM-backed file is a possible carrier. The recovery one-BL candidate
does not justify another phone boot.
The direct SSHRD route has now been device-tested. The exact restore ramdisk
contains entitled `seputil --load`, which invokes selector 6. Its launchd
skips `data-protection` under `rd=md0`; a first manual firmware load at SSH
login was inferred, not measured beforehand. The operator-approved isolated
base build and host ramdisk bake passed. In one fresh-ticket boot, both
nonces stayed stable, SSHRD reached SSH, and the baked `sepi` was readable
from the ramdisk. A host guard typo (`/usr/bin/grep`, absent there) stopped
the first attempt before the load. The corrected same-boot command printed
`load-start`, then SSH closed without `load-return`; Serialis captured
`SEP ROM boot panic` in `kernel_task`. The exact restore kernel's manager
receive branch at raw `0x21a1cb0` selected its state-4 ROM-panic-buffer
handler, which reached `SEPROMPanicBuffer.cpp:71`. No alive or `0xfd`
message was observed in that run. The receive counter reached its expected
ROM-panic-buffer length, so SEP-origin mailbox words reached the AP in this
restore boot. This directly places a failure before
SEPOS advertisement in the freshly signed **restore-mode** load. It does
not establish that the earlier normal-mode saved-ticket run has the same
cause. The unchanged 19-member normal control was then booted and reached
`backboardd` and `lockdownd` without panic. No Preboot/Data write or erase
occurred. Exact artifacts and the host correction are in
[`sshrd-direct-sepi/README.md`](../../research/sep-24c101-probes/sshrd-direct-sepi/README.md).
The exact ROM panic has since been decoded to status `0xe5` and return
offsets `0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80`. Public Cebu B1
ROM instructions match the return sites; A0 does not match `0xa154` as a
call return. In B1, `0x67b4..67bc` deliberately emits `0xe5` when the
platform/config predicate `W23` is nonzero on the parser's zero-output
arm. `W23` depends on cached MMIO flags and a ROM mailbox opcode-9 mode
latch; the recorded panic does not identify the failing subcheck.
This is **not** proof of a ticket/nonce rejection or of the earlier
normal-mode `0xfd` root cause. The two previously reported restore-kernel
call targets `0x219e7a0` and `0x21c692c` were transcription errors;
their exact `BL` bytes resolve to `0x219a7a0` and `0x21c292c`. The
tracked decoder and instruction evidence are in the linked research note.
Two fresh-ticket manual `sepi` loads then tested the corresponding normal
iOS root path. A four-byte DeviceTree edit set
`/chosen/sepfw-load-at-boot=0`; Serialis confirmed that stock
`data-protection` skipped its automatic load. The first boot uploaded a
secondary RAM disk, but no `/dev/md*` appeared. A hash-verified, operator
approved copy of `sepi` to one `/private/var/run` Data path reached stock
`seputil --load` and fired the existing A22 terminal trap on raw SEP word
`0x00ff00ff`, before the ROM panic payload. The cleaner follow-up omitted
the RAM disk and reversed exactly the 14 A22/A23 trap bytes while keeping
the tested endpoint poll. Its normal root, fresh-ticket manual load
produced a full SEP ROM panic. The guarded decoder returned **the same
`0xe5` and six ROM addresses** as the restore SSHRD run, before IMG4 ACK,
alive, or `0xfd`. This establishes a ROM platform/config failure for the
normal-root **manual-load** path, independently of restore mode and a stale
ticket. The original saved-ticket automatic-load run had flag 1, reached
IMG4 ACK, and recorded no ROM panic; its later silence is still a
separate unresolved path. The subsequent verified control boot reached
`backboardd` and `lockdownd` without panic in the captured Serialis
segment. Exact boot files, hashes, mistakes, and limits are in
[`normal-ram-sepi/README.md`](../../research/sep-24c101-probes/normal-ram-sepi/README.md).
The attempted `--slot 2` follow-up did not load firmware: normal iOS
`seputil` rejected that option with status 22, even though the binary is
byte-identical to the restore-ramdisk copy containing the option string.
The host's initial claim that automatic loading defaults to slot 2 was
wrong for these no-IM4R images: the exact automatic branch uses `0xff`,
and the checked manual default also remains `0xff` when its `Sandcat`
registry node is absent. The phone was returned to the verified control.
More importantly, the kernel itself reads `sepfw-load-at-boot` in the
incoming SEP opcode-`0x0e` handler and takes a distinct flag-0 response
arm. Whether that opcode was received in the manual runs is not recorded.
The restore SSHRD DeviceTree was flag 1 yet its manual load also failed
with `0xe5`, so the flag-0 arm is not necessary for this error. A
one-instruction branch probe was built and verified on the host but left
unbooted because its result could be ambiguous. A later guarded carrier
delivered fresh `sepi` to the flag-1 boot path; its distinct ROM result is
recorded below.
Focused Cebu B1 ROM tracing now shows that the Booter's `0xff/0x6a`
"SEP accepted IMG4" ACK is sent at ROM `0x68bc` **before** the ROM's
cache/MMIO, descriptor, image mapping, and low-level handoff calls at
`0x68f0`, `0x6968`, and `0x6b68`. The ACK never established SEPOS
execution. The bounded post-ACK callees show MMIO checks and panic
paths, not an evident IM4M/SEP-nonce comparison. ROM panic writing
on the first non-reentrant entry precedes its buffer with `0x00ff00ff`;
reentrancy or a stalled send may hide that header. The original A22/A23
boot did not trap on that word. The remaining original-path possibilities include
a silent ROM MMIO wait, failure around handoff, and SEPOS startup or AP
receive failure. No one has yet measured which occurred on this phone.
The host-only `uStuff` descriptor alias was correctly rejected:
`SEPFW` has a separate allocation. A new guarded iBEC branch instead
calls the stock `SEPFW` writer with the recovery upload handler's parsed
`sepi` tuple and five stack arguments. Device testing reached the
kernel's SEP boot path. The first A22 variant caught a pre-ACK
`0x00ff00ff` ROM panic header. The nonterminal variant hit Booter's
send-failure panic while the ROM panic was arriving. A one-instruction
diagnostic continuation captured the complete ROM buffer: status
`0xe5`, return offsets `0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80`.
This is the same exact ROM failure as both earlier manual fresh loads.
The saved-ticket comparison used the same carrier and kernel, with both
ticket nonces mismatching the live AP and SEP nonces. It reached
`SEP accepted IMG4` and initial userspace, but never alive or `0xfd`
and later panicked `Failed to initialize SEP`. Thus fresh ticketing is
not a sufficient fix. The ticket-dependent ROM branch and the original
saved-ticket post-ACK silence remain distinct unresolved stages.
After the operator returned the phone to pwnDFU, the unchanged verified
19-member `.ios2731/Ramdisk` control boot reached `SEP accepted IMG4`,
`backboardd`, and `lockdownd` without panic in the captured Serialis
segment. The phone was left in that normal control boot.
Host ROM tracing corrected the parsed nonce field label from `nons` to
`snon` and found two ways to reach the fresh `0xe5`: failed generic
manifest validation clears the parser flag, or a successful validation
is followed by a false platform/SEP-nonce policy result. A host-only
Apple TSS request reissued the **saved** AP/SEP nonce pair: the new
ticket has the same 47 image entries and certificate chain, but changes
only `srvc`, `srvn`, and signature. A 19-member boot set using that
ticket and the same genuine carrier was hash-verified and booted once.
Both ticket nonces mismatched the stable live AP/SEP pair. Unlike the
earlier saved-ticket ACK and fresh-ticket `0xe5`, this boot timed out
waiting for the ROM ACK (`0xe00002d6`); no ROM panic buffer, alive
marker, or `0xfd` was captured. The reissued ticket differs from the
saved one only in `srvc`, `srvn`, and signature, but those runs also had
different live device state. Their distinct outcomes do not isolate a
ticket field or establish a third ROM policy branch. The unchanged
verified control boot was restored afterward and reached `backboardd`
and `lockdownd` without panic in its captured segment. The cause of the
original saved-ticket post-ACK SEPOS silence still needs direct evidence.
Host verification found valid RSA/SHA-384 signatures over the encoded IM4M
properties in the saved, fresh, and reissued tickets using their included
certificates; ROM trust and policy are separate questions. Exact kernel
and Cebu B1 ROM instruction traces show that both the stock
`sepfw-loaded` constructor and selector-6 manual load construct a mode-0
firmware object, whose opcode-6 route selects `sepi` when its final mode
byte is zero. The final packet byte was not captured. The fresh `0xe5`
and saved ACK reached past ROM's initial image-type selection, so a
generic `sepi`/`rsep` mismatch is not the measured failure. The proposed
sequential `sepi` ACK then `rsep` parse was incorrect; the ROM selects
one mode for that invocation. Instruction offsets and the remaining
runtime limit are in [the AKS run note](SEP_24C101_START_SKIP.md#ticket-signature-and-sep-image-mode-checks-host-only).
Further host tracing found a no-timeout ROM wait in the image handoff:
ROM sets bit 16 at SEP `0x242400044`, then polls bit 0 at
`0x24240004c`. The exact DeviceTree and stock mailbox code support AP
aliases at SEP MMIO `+0x44/+0x4c`. A guarded A27 ten-second read-only
trap was prepared with 19 verified artifacts. A single late snapshot
can narrow the handoff state, but its
reset/latch semantics and the ROM PC would remain unproved. See
[the exact instruction and probe record](SEP_24C101_START_SKIP.md#rom-handoff-wait-and-guarded-ap-register-read-host-prepared).
The A27 boot has now run: after the IMG4 ACK, its ten-second guarded
V4 read found MMIO `+0x44=0`, `+0x4c=0`, and no pending outbox bits;
the manager was state 5/power 2, Booter ACK status `0x65`. The designed
trap occurred before the existing SEP panic, with no alive or `0xfd`
message. Bit 16 being clear weakens a persistent final ROM handoff-wait
explanation, but unknown reset/latch behavior prevents locating the ROM
PC from this one snapshot. The earlier host-only isolated-work-dir
launch failed before upload; its corrected retry produced this result.
The operator returned the phone to pwnDFU, and the verified control
boot again reached `backboardd` and `lockdownd` without panic at its
captured checkpoint. Detailed register values, serial offsets, and
hashes are in [the A27 device result](SEP_24C101_START_SKIP.md#a27-device-result-no-handoff-start-bit-at-ten-seconds).
Host tracing found two earlier no-timeout ROM waits on the same
image-handoff path, one for word `0xa050c030` at SEP
`0x23d2bc004`, then bit 30 at `0x23d2bc010`. Correction: the
actual A27 DeviceTree **does** map candidate AP aliases
`0x3d2bc004/010` through PMGR, APCIE, and sochot ranges. A28
mapped that page through the exact kernel's source-equivalent
`ml_io_map` wrapper, but its **first read** at `0x3d2bc004`
triggered an LLC bus-error panic. The backtrace LR, after subtracting
the recorded KernelCache slide, points to the injected first `ldr`.
Thus DeviceTree range membership did not make this candidate alias
readable. No ROM wait value or PC was obtained, and the reason for
the bus error is unproved. The separate post-ACK descriptor path
also has a no-timeout wait at SEP `0x241500004`, whose candidate AP
address is absent from this DeviceTree. ROM code writes command 2 and
sets that busy bit before waiting for it to clear; this is mandatory
on that path after its earlier checks. The ACK does not prove those
checks returned, and no live value or ROM PC has been obtained.

The fresh-ticket `0xe5`
policy comparison separately involves an IM4M-derived 48-byte
validator output and a hardware-record-derived 48-byte value with
unknown semantic identity. The callback algorithm is identified below
as SHA-384; their live equality is unproved. This does not explain the
saved-ticket post-ACK silence. **Correction:** the iBEC zero-result
stub previously assigned to `boot-manifest-hash` belongs to the next
`trusted-boot-policy-measurement` property. The actual manifest-hash
builder conditionally reads 48 bytes from AP-side hardware. See
[the fresh-ticket policy trace](SEP_24C101_START_SKIP.md#fresh-0xe5-mode-1-policy-comparison-host-trace)
and [the A28 device result](SEP_24C101_START_SKIP.md#a28-device-result-candidate-ap-alias-bus-errors-on-first-read).

The operator returned the phone to pwnDFU after A28, and the
unchanged verified control boot again reached `backboardd` and
`lockdownd` without panic at its recorded checkpoint.
A later pwnDFU handoff from an older recovery request was observed
live and used for one more verified control boot, which again reached
`backboardd` and `lockdownd` without panic.
Further host comparison found that the executed iBEC's only code patch
replaces a stack-canary mismatch branch at raw `0x2367c` and forces
the surrounding parser's return to zero at `0x23680`; its resolver
description overstates the branch's ASN.1 semantics. The stock iBEC's
conditional `boot-ios-diagnostics` flag setter and property builder
are unchanged in the executed image, and the live flag value is
unmeasured. The SEP type-2 record behind the candidate fresh-ticket
48-byte policy comparison is read through SEP-side controller registers;
its contents are unavailable in the ROM image. Separately, the exact
AP SEP mapping does not provide a verified read of the earlier ROM
command-2 busy register. These corrections narrow the host evidence
but do not locate the saved-ticket post-ACK stall or justify a SEP fix.
A stock-chain A/B was considered, not booted: the fresh-ticket route
would encounter the already measured absent Preboot SEP file, while
the saved-ticket stock iBEC outcome and serial visibility are unknown.

Further host trace found several Cebu B1 ROM writes to SEP
`0x241280000` registers before the mandatory command-2 wait, but no
validated AP read of that block or decoded ROM progress marker.
`AppleSEPTraceBuffer` polls a separate `TRAC` shared-memory ring; its
timer log records only AP setup. `CPUT` CPU trace allocation is gated by
`sep-cputrace-size`. A27/A28 logged zero physical address and size, and
their boot arguments omitted that option. The setup function did run,
so those zero values do not indicate a denied debugger gate. No ROM
writer or ROM-PC format for `CPUT` was found; adding the boot argument
alone would not identify the stall. The host-only instruction paths and
trace limits are in [the post-ACK trace-source check](SEP_24C101_START_SKIP.md#post-ack-rom-writes-and-ap-trace-source-check-host-only).
ROM `0x6138..6154` also shows that `W23`, the enable input for the
fresh `0xe5` branch, comes from hardware-derived flags in SEP RAM.
Its value was 1 in the fresh panic but was not captured in the saved
ACK boot. This does not establish which `W24` predicate failed or why
the saved boot went silent after ACK. See [the exact flag trace](SEP_24C101_START_SKIP.md#fresh-0xe5-policy-enable-input-rom-hardware-flags).
The bounded `W24` trace found mode-1 descriptor validity and a
48-byte comparison after an indirect SEP RAM callback. ROM startup
copies that table from raw `0x14198`, identifying its first target as
raw `0x11c4c`; the callback produces SHA-384 over the complete
DER-encoded IM4M object inside IMG4's context-0 wrapper. The live
digest, the controller's compared value, and the fresh run's validity
flags remain unmeasured. The
optional `PEOR`/`SECE` tag checks are not a demonstrated cause in the
decoded saved or fresh diagnostic tickets. See [the validator trace](SEP_24C101_START_SKIP.md#fresh-0xe5-w24-validator-bounded-host-trace)
and [the callback correction](SEP_24C101_START_SKIP.md#correction-copied-rom-callback-computes-a-48-byte-sha-384-digest).
The exact iBSS/iBEC DeviceTree builder conditionally reads the 48-byte
AP-side `0x23b0b8000+0x30` record, whereas its zero-result stub serves
the following trusted-policy property. A separate iBEC helper can write
that AP record from RAM `0x27e990`. The bounded producer is an Image4
validator output: `0x211cc..211e8 -> 0x21a68..21a7c -> 0x654a4`
copies 48 bytes there and sets a validity bit, then
`0x659b0..65a54 -> 0x36a4c` can publish them to AP hardware. Another
path can seed that RAM from the prior AP hardware value. Execution of
these paths during the fresh failure, the selected Image4 context,
and the value then published remain unmeasured. No direct iBEC
construction of the SEP controller's `0x241480000` record address was
found. Its producer, value, and connection to the saved-ticket post-ACK stall
remain unproved.
The archived `iBoot.raw` is the stock iBEC raw image, not a separate
normal-iBoot manifest producer. The pre-iBEC fresh-ticket runner mints
its ticket after uploading raw iBSS; whether that affects the controller
record is unproved.

A host follow-up checked the independent iOS 14 T8030 emulator report
and the boot-mode hypothesis. A13 and the XS fork share the recovery
iBEC plus `rdtr`/`rkrn` packaging pattern; tags alone do not identify
an A13-only mistake. A later guarded saved-ticket boot captured the
genuine iBEC `SEPFW` five-word tuple with a nonzero `0x6aaaad` byte
count, exactly the uploaded IMG4 size. Its kernel trapped before the
opcode-6 send and captured the final mode byte `0x00`. These are
AP-side boundary values, not a post-ACK SEP progress measurement.
Both tested tickets lack `AMNM`, so the mode-1 48-byte comparison is a
candidate for fresh `0xe5`, but the
parser flag and cached-record validity remain alternatives. The
independent report and direct discriminator are in the
[external review brief](../reviews/SEP_24C101_EXTERNAL_REVIEW_BRIEF.md#host-follow-up-to-independent-mode-assessment).
The subsequent verified control boot's lockdown `BootManifestHash`
decoded to 48 bytes and exactly matched SHA-384 of the saved IM4M;
it differed from the tested fresh and reissued IM4Ms. This identifies
the current AP-visible manifest hash. A later approved, temporary
read-only IORegistry reader directly measured the live 48-byte
`/chosen/boot-manifest-hash`: it was nonzero and exactly matched the
lockdown value and saved IM4M SHA-384. This disproves a zero live
DeviceTree hash as the cause of the saved-ticket control boot's
post-ACK silence. Neither readback measures the SEP controller's
type-2 record or the fresh run's earlier state. The failed diagnostics
relay query and successful direct read are in [the run note](SEP_24C101_START_SKIP.md#normal-boot-ioregistry-query-limit-and-lockdown-manifest-readback).

Exact serial offsets, immutable segment hashes, and host command evidence
are in [the AKS run note](SEP_24C101_START_SKIP.md).

After a registration fix is demonstrated, validate stock AKS calls and real
SEPOS responses separately, then passcode/Data Protection and userland
CryptoTokenKit. Until those device results exist, report this work as an
experimental resolver and a measured AKS start blocker, not native SEP
support.
