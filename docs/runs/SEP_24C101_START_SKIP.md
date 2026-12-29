# 24C101 AKS start-call discriminator

Target: iPhone 11 (`iPhone12,1`, `n104ap`), iOS 27.3.1 `24C101`.
For the current conclusion and active boot-set state, see
[the research checkpoint](SEP_24C101_CURRENT_STATE.md).
Status: chronological device and host evidence through the A22/A23 mailbox
probe and control recovery; native SEP remains unverified.
This experiment uses the ordinary normal-boot DeviceTree and keeps the
previous SEP selector shim. No restore or provisioning is involved.

## Question

The [first SEP runs](SEP_24C101_N104AP_2026-12-27.md) reached the SEP trace
timer but not lockdown. A `boot-jit --serial` control reached the Home screen.
After holding the ordinary DeviceTree fixed, the SEP kernel still stalled.
The isolated change is therefore in the kernel's AKS patch-plan replacement,
but the stalled run did not identify which AKS instruction or path matters.

The reviewed `boot-jit` plan NOPs one indirect call in
`AKSUserClient::start`. The first `boot-sep` plan left that call intact while
replacing the old inline `externalMethod` stub with a selector shim. This
diagnostic keeps all 197 `boot-sep` records and adds only the original
`kernel.aks.start.sep-call` record. It tests whether preserving that call is
required for the observed stall. It does not itself prove live SEPOS access.

## A13 instruction evidence

Bounded radare2 disassembly of the clean, private 24C101 raw kernel is saved
at `.ios2731/sep-research/aks-start-24C101-r2.txt`. The raw kernel SHA-256 is
`4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1`.
The relevant sequence is:

| VA | Raw offset | Instruction | Role established by local data flow |
| --- | ---: | --- | --- |
| `0xfffffff009151940` | `0x214d940` | `BLRAA X9,X17` | Calls the authenticated `+0x378` slot of the object loaded from client `+0xd8`. |
| `0xfffffff009151944` | `0x214d944` | `LDR X1,[X19,#0x110]` | Loads the client's `+0x110` field as the next call's argument. |
| `0xfffffff009151958` | `0x214d958` | `LDR X8,[X16,#0xa0]!` | Loads an authenticated virtual slot from the first call's result. |
| `0xfffffff009151960` | `0x214d960` | `BLRAA X8,X16` | The uniquely matched call NOPed by the existing `boot-jit` plan. The callee's exact identity is unverified. |
| `0xfffffff009151964` | `0x214d964` | `LDRH W8,[X19,#0xf0]` | Reads client flags after the call. |
| `0xfffffff009151968` | `0x214d968` | `TBNZ W8,#4,...` | Tests A13 flag bit 4. The fork's A12-specific pattern tests bit 3 and uses `BLRAA X9,X17`; it cannot be copied byte for byte. |

The first `BLRAA` is left intact. The discriminator changes only the second
call from raw word `0xD73F0910` (`BLRAA X8,X16`) to `0xD503201F` (`NOP`).
The offset is a recorded result, not a runtime lookup: the resolver uses its
unique relocation-masked AKS start-call signature and guarded preimage.

### Resolved call target

Further bounded radare2 analysis followed the A13 vtables and constructor
chain; disassembly is preserved in ignored `aks-start-full-24C101-r2.txt`,
`aks-provider-start-24C101-r2.txt`, and `aks-workloop-slot-a0-r2.txt`.
The `AppleKeyStoreUserClient` vtable slot 86 points into the containing start
method. At `0xfffffff009151900`, that method calls an imported factory with
`X0=userclient`, `X1=0`, then stores its result at client `+0x110`. The
factory's GOT target reads `IOCommandGate::gMetaClass` and initializes it
with the owner, identifying this field as the client's command gate.

Client `+0xd8` is an `AppleKeyStore` provider reference. Its vtable `+0x378`
method at `0xfffffff00914697c` returns provider `+0xa8`; the provider start
path constructs that object with a vtable adjacent to
`IOWorkLoop::MetaClass::vtable`. The second `BLRAA` passes the provider's
workloop in `X0` and the command gate in `X1` to its vtable `+0xa0` slot.
That slot resolves to `0xfffffff00a97639c` and forwards the gate as an event
source to a virtual `+0xe0` method with selector `0`. **`addEventSource` is a
strong semantic inference from this data flow, not an independently recovered
symbol name.** The call is workloop registration, not a direct SEPOS command.

This revises the old patch summary, which called the instruction a
“SEP-dependent call.” Skipping registration is consistent with the booting
diagnostic's later AKS client-open hang. Restoring it reproduces the early
boot stall even with the old inline `externalMethod` stub. The exact wait or
later side effect that causes that stall is still unresolved.

## Implementation and host verification

- `KernelAKSResolver.startSkipRecord` shares the same semantic record between
  the reviewed plan and this diagnostic. `KernelBootWithSEPStartSkipResolver`
  composes `boot-sep` plus that record. The CLI exposes only
  `resolve/apply kernel boot-sep-start-skip`; it does not select the diagnostic
  for a normal `fw get-boot` action.
- `make release` passed. `swift test -c release --filter
  KernelLiveSEPResolverTests` with the clean private raw kernel passed
  **4 tests, 0 failures, 0 skips**. The new test checks the record delta,
  exact original/replacement words, guarded application, and altered
  preimage failure. Logs are in `.ios2731/sep-research/`.
- `liter8 apply` emitted 198 records from the clean KernelCache IM4P.
  Independent replay checked nonempty, equal-length, in-bounds,
  nonoverlapping records, every clean preimage, and exact output bytes.
  All 197 shared `boot-sep` records are identical; the only added ID is
  `kernel.aks.start.sep-call`. The resulting raw kernel differs from the
  failed SEP kernel at precisely `0x214d960..0x214d963`.
- `liter8 img4 create --fourcc rkrn` reused the same device ticket. Manifest
  extraction matched the input ticket byte for byte. The signed diagnostic
  `Kernelcache.img4` differs from the failed SEP IMG4 at precisely
  `0x214d9a4..0x214d9a7`; both files are 68,101,832 bytes. Diagnostic IMG4
  SHA-256: `6528afc99d0c96780a43e14f5361941d54eb6567cc4707f4001ea98e43da0f1c`.
- The ignored, research-composed set is
  `.ios2731/sep-research/Ramdisk.sep-start-skip.normal-dt.research/`.
  Its manifest SHA-256 is
  `508fec407aa90d787c05d9b33d72d1316a83522462351f36aaba73fa1624524e`.
  All 19 artifact hashes were checked against it. Against the previously
  booted ordinary-DeviceTree SEP isolation set, only `Kernelcache.img4`
  differs, by the four bytes above. `.ios2731/Ramdisk/` still holds the
  verified, successful `boot-jit --serial` control.

## Device result

The operator returned the same phone to usbliter8 pwnDFU. A host query matched
CPID `0x8030`, board `0x04`, `n104ap`, and `PWND: usbliter8`. The verified
diagnostic set was staged at `.ios2731/Ramdisk/`, and the previous known-good
set was preserved at
`.ios2731/sep-research/Ramdisk.control-before-start-skip/`. All 19 artifact
hashes matched after staging. The Serialis capture was already open; this run
starts at byte offset `905900` in that file. `fw boot --work-dir .ios2731
--board n104ap` exited 0 after `bootx`.

An immutable 308,912-byte segment is saved privately at
`.ios2731/sep-research/serialis-start-skip.snapshot-final.raw`, SHA-256
`85ed66320a6b2b171554b6ecf2c3a8221040a97a4491cb93d6f4403fd9c821f2`.
The segment records SEP IMG4 acceptance at line 1733, the `keybag` task start
at line 2221, the SEP trace timer at line 3192, and `backboardd` at line 3686.
It has no `panic(cpu` marker. These are line numbers in the isolated segment,
not in the growing Serialis file.

Lockdown then returned `ProductType=iPhone12,1`, `ProductVersion=27.3.1`,
`BuildVersion=24C101`, and `ActivationState=Activated`. Read-only SSH reached
the phone; a process listing showed `SpringBoard`, `backboardd`, `securityd`,
`lockdownd`, and `mobileactivationd` running. The structured observation is
saved in ignored `start-skip-device-observation.json` beside the host log.

**Conclusion:** in this one controlled comparison, changing only the
`AKSUserClient::start` call to a NOP changed the endpoint from an early-boot
stall to a reachable normal boot. This strongly implicates that call in the
original stalled plan. Repetition would establish its consistency. Neither
lockdown, `Activated`, nor SEP IMG4 acceptance proves a live SEPOS reply;
activation may use existing state.

## Post-boot keybag stall

After the successful identity checks, lockdown returned `Activated`, but its
`PasswordProtected` property query timed out. **This occurred before the
MobileKeyBag probe**, so the probe cannot be called the initial cause of a
lockdown stall. A later generic lockdown identity query also timed out. SSH
and process listings remained responsive, with SpringBoard and lockdownd
still present.

The existing signed, getter-only `../research/spawnprobe/mkbprobe` was copied
to `/var/root/l8sep-mkbprobe-24c101` and read back byte for byte. Its SHA-256
is `1a7aeb2b434a565ecc609c8503fc7cfab2b562cc409ab07377520f70eb35cb7c`.
A timed run returned timeout status 124. A second run with line-buffered
stdout printed its pre-call header, then did not return from its first getter,
`MKBDeviceUnlockedSinceBoot`. No output value for that getter was observed.

A three-second, target-only spindump sampled the hung getter 30 times. All 30
samples had the same `MobileKeyBag + 5488` → `AppleKeyStore + 9624` →
`AppleKeyStore + 5632` → `libdispatch` → `AppleKeyStore + 5704` →
`AppleKeyStore + 10020` → `IOKit + 55268` → `IOKit + 55468` →
`libsystem_kernel + 3284` call chain. The private report is
`.ios2731/sep-research/mkbprobe-start-skip.spindump.txt`. These libraries
are stripped in this report, so the exact IOKit function is **not confirmed**.
The `dispatch_once` placement is consistent with a first connection-open
stall; the fork separately recorded a similar getter stack in `IOServiceOpen`.
No selector or handle was captured here. In particular, the fork's negative
per-user handle support is not yet a justified fix for this root-run getter.

This means the one-instruction plan restores a reachable normal boot but has
**not** restored a usable keybag path. The currently installed `ctkd` and
keychain shims also need separate inspection before any hardware-backed
keychain claim; the provisioning path can install SEP-less variants.

## Prepared second boot discriminator

`boot-jit-aks-start` keeps the reviewed inline AKS `externalMethod` stub and
removes only its start-call NOP. Its 134 records equal the 135-record
`boot-jit` plan except for `kernel.aks.start.sep-call`. The exact 24C101
resolver test passed with the other SEP tests: **5 tests, 0 failures, 0 skips**.
An independent replay checked all 134 record preimages, bounds and output.
The signed diagnostic IMG4 differs from the successful `boot-jit --serial`
control at only `0x214d9a4..0x214d9a7`, restoring `BLRAA X8,X16`. Its SHA-256
is `b8d7172dd46dfed36e97d1ad9e30c68a78bf8d3e737b91444780429a959e58e5`.
The research-composed set is
`.ios2731/sep-research/Ramdisk.boot-jit-aks-start.normal-dt.research/`;
manifest SHA-256
`697a891663571785c46b6b3ec795e6fecf38d18befc514e988df75a85245f0fd`.
All 19 artifact hashes match.

The operator returned the same phone to usbliter8 pwnDFU. A fresh host query
matched CPID `0x8030`, board `0x04`, `n104ap`, and `PWND: usbliter8`.
The set was staged at `.ios2731/Ramdisk/` and reverified; the previously
booted start-skip set was preserved in
`.ios2731/sep-research/Ramdisk.start-skip.device-booted/`.
Serialis started this run at byte `1287445`. `fw boot --work-dir .ios2731
--board n104ap` reached `bootx` with host exit 0. The immutable 145,546-byte
segment `.ios2731/sep-research/serialis-jit-aks-start.snapshot-4.raw` has
SHA-256 `78dce94e597929f25689ea1cb1ee88ef5d2b4b043e6ff7ebaa5473ab0665b59d`.
It reaches the SEP trace timer at segment line 2542, then emits no more bytes
for **115 seconds** across two snapshots. There is no `backboardd` or
`panic(cpu` marker, and lockdown is unavailable. The structured observation
is in ignored `jit-aks-start-device-observation.json`.

This is the remaining cell of a controlled 2x2 comparison, with bootloader,
DeviceTree, SEP IMG4, TXM, ticket and serial argument held fixed:

| AKS start call | AKS externalMethod | Observed normal boot |
| --- | --- | --- |
| NOP | Reviewed inline stub | Yes, known-good `boot-jit`. |
| Stock | New selector shim | No, stalls at SEP trace timer. |
| NOP | New selector shim | Yes, but keybag getter times out. |
| Stock | Reviewed inline stub | No, same SEP trace-timer stall; no lockdown after 115 seconds. |

The fourth cell demonstrates that retaining the stock start call reproduces
the early stall **even when the old inline stub replaces externalMethod**.
This does not prove the call itself sleeps: it could return after creating a
state that stalls another path. The new selector shim is not required for
that early failure. Trace the indirect call and its endpoint setup before
changing handle predicates. The start-skip cell separately needs connection
open and keybag repair before a live SEPOS claim.

The shim's file range `0x3a81574..0x3a816c0` is past the inner `__KLD`
file/section end `0x3a81480`. Loader retention is unresolved. The fork's
120-byte DER state reply came from an A12 implementation and remains
unverified for this A13 kernel. The current test isolates the start call;
neither issue is assumed fixed by its result.

## Return to the working serial control

After the fourth-cell stall, the operator returned the same 24C101 iPhone 11
to usbliter8 pwnDFU. The host query again matched CPID `0x8030`, board
`0x04`, `n104ap`, and `PWND: usbliter8`. The failed set was preserved at
`.ios2731/sep-research/Ramdisk.jit-aks-start.stalled/`, while
`.ios2731/Ramdisk/` was restored to the previously booted `boot-jit --serial`
set. Its manifest SHA-256 is
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`;
all 19 artifact hashes matched before upload.

`fw boot --work-dir .ios2731 --board n104ap` exited 0 after `bootx`;
the host transcript is ignored
`.ios2731/sep-research/boot-control-after-2x2.host.log`. The Serialis
segment began at byte `1433930`. Its immutable 239,225-byte success snapshot,
`.ios2731/sep-research/serialis-control-after-2x2.snapshot-success.raw`, has
SHA-256 `f4278e497c9aed81c46e4b624512d6dbbd7edfa133c4467cd5c249634c4d2f52`.
It passes `backboardd`; lockdown then returned `iPhone12,1`, iOS `27.3.1`,
build `24C101`, and `Activated`. No erase, restore, or provisioning was run.

## AKS start call path and next discriminator

Bounded 24C101 disassembly in ignored
`.ios2731/sep-research/aks-a13-start-gate-analysis.md` identifies the NOPed
`BLRAA X8,X16` at raw `0x214d960` as the workloop's
`addEventSource(clientCommandGate)` call. The real control gate's
`runCommand`/`runAction` path can acquire the workloop lock or sleep if the
gate is disabled, but the two boot traces do not identify which path ran.
After the call, a bit-4 test at raw `0x214d968` conditionally enters a helper
that queries `ACMCredentialTypePassphraseEntered`. Whether bit 4 is set on
this boot is not yet measured.

The exact-24C101 research resolver
`boot-jit-aks-start-skip-helper` retains `addEventSource` and replaces only
`TBNZ W8,#4,+0x20` (`08 01 20 37`) with a branch to that instruction's
existing common target (`08 00 00 14`). It keeps the reviewed inline
`externalMethod` stub. A successful boot would implicate the conditional
helper or its side effects. Another early stall would leave the workloop call,
an already-set bit 4, and later AKS/SEP work open; the next precise test
would mark return from `addEventSource`.

### Host-only preparation of that discriminator

`make release` passed, and the focused exact-input Swift test executed
**1 test with 0 failures and 0 skips**. `liter8 apply kernel
boot-jit-aks-start-skip-helper` emitted 135 records from the clean 24C101
IM4P. Independent replay matched the entire 68,091,904-byte raw output,
SHA-256 `564fe6b0f68e3595725e46df4033e1aac2208a15e1241cf41f7245afa17aeff0`.
All 134 records from the failed `boot-jit-aks-start` set were identical;
the new record alone changed raw instruction `0x214d968` (three differing
bytes within the four-byte instruction).

The new 68,101,832-byte signed `Kernelcache.img4` has SHA-256
`4001641fd1ba5fb607344102cb29b2a5f9221a631a0cdeb0d886b0d23c87eaef`.
Its embedded ticket matched the existing input ticket byte for byte. Against
the failed `boot-jit-aks-start` IMG4, only the instruction at container
`0x214d9ac` changed. The isolated research boot set is
`.ios2731/sep-research/Ramdisk.jit-aks-start-skip-helper.research/`, with
manifest SHA-256
`32878f595a6624d2265442b27e7fe7a27215a385d20789b67e43c45b85b541e4`.
All 19 artifact hashes match. Compared with the failed set, only
`Kernelcache.img4` differs. The same is true when comparing artifact hashes
with the working control; schema, profile, mode, and TXM plan also match.
This set has **not** been booted. The working
`boot-jit --serial` control remains staged at `.ios2731/Ramdisk/`.

The separate [AKS open probe](../../../research/sep-24C101-aks-probe/README.md)
has a host-tested linked interposer variant. Its invalid-service
`IOServiceOpen` self-test fired both enter and return events from the linked
dylib on macOS; the main-executable interposer emitted no events. The iOS
variant has been built and signed but not run on this control session.

### Device result: post-registration helper bypass

The operator returned the same `0x8030`/`0x04` `n104ap` phone to
usbliter8 pwnDFU with Serialis capturing. The research set above was staged
at `.ios2731/Ramdisk/` after all 19 hashes were rechecked. The working
control was preserved at
`.ios2731/sep-research/Ramdisk.control-before-skip-helper/`. Serialis began
this run at byte `1685346`; `fw boot --work-dir .ios2731 --board n104ap`
reached `bootx` and exited 0.

The immutable 144,516-byte snapshot is
`.ios2731/sep-research/serialis-jit-aks-start-skip-helper.snapshot-120s.raw`,
SHA-256 `c55b5b22bbfdae1099a2c2ab067e93c0cb058f427c3db500107e05b15aac2472`.
Its final line (2526) contains the SEP trace timer. No bytes followed for
at least 133 seconds; there was no `backboardd`, kernel-panic marker, or
lockdown device. The structured result is in ignored
`jit-aks-start-skip-helper-device-observation.json`.

Forcing the common branch did **not** rescue early boot. It rules out the
conditional ACM helper as a sufficient single fix. It does not show whether
`addEventSource` returned: the device might block inside that call, bit 4
might already bypass the helper, or later work might stall. A return marker
after raw `0x214d960` is the next discriminating boot. The phone remains in
this stalled diagnostic state until another pwnDFU boot.

Line-by-line comparison of the segment snapshots found the same 22 named
launchd boot-task starts, from `exclaves-boot` through `aidearlyboot`, in
this run and the preceding stock-start run. Neither starts `tzinit`; the
successful control starts `tzinit` and later reaches `backboardd` and
lockdown. The successful control also prints the SEP trace timer, so that
line is a last-observed marker in the stalled runs, not a failure signature.
The ignored
`.ios2731/sep-research/START_CALL_SERIAL_COMPARISON_2026-12-27.md` records
exact segment offsets and hashes.

## Post-`addEventSource` return trap prepared

`KernelAKSResolver.startReturnTrapRecord` requires the complete clean
24C101 `n104ap` raw kernel hash and size, finds the unique AKS start-call
sequence, and checks the exact post-call `LDRH W8,[X19,#0xf0]` at raw
`0x214d964`. It replaces that one instruction (`68 e2 41 79`) with
`BRK #0xA13` (`60 42 21 d4`). The marker is terminal if reached and is
intended only for this controlled diagnostic. The focused release test
executed **1 test, 0 failures, 0 skips**; it covers the stock-start and
start-NOP compositions, the marker preimage, guarded application, and
wrong-input rejection.

Two host-only research sets have been generated from the same clean IM4P:

| Plan | Comparison base | Kernel IMG4 SHA-256 | Boot manifest SHA-256 |
| --- | --- | --- | --- |
| `boot-jit-aks-start-return-trap` | Stalled stock-start `boot-jit-aks-start` | `e250f6e7692b0c7a9951dca56d2e215680dc674ae0a70b21532677afd0ee1cad` | `a836206d94e7b6882dbf7c98bded313cf813c1a513f6e7ac5fcd34f878e45a06` |
| `boot-jit-aks-return-trap-control` | Working start-NOP `boot-jit` | `a254775ff4781cd41f5afd59d1d01986fb1d3ccd09d9e28a69006e05faeb11b2` | `973127cb1b0eee726fa8d91b1b9b7ac5218f9424e44a3678affac77368dc0597` |

Independent record replay matched both complete raw kernels. Each IMG4
differs from its respective base at only the four bytes of container
instruction `0x214d9a8`; each embedded ticket matched the input ticket
byte for byte. The ignored sets are
`.ios2731/sep-research/Ramdisk.jit-aks-start-return-trap.research/` and
`.ios2731/sep-research/Ramdisk.jit-aks-return-trap-control.research/`.
All 19 artifacts in each set match their manifests. Neither has been booted.

The calibration set has the reviewed start-call NOP immediately before the
BRK, so that path should reach the marker. A distinctive BRK trap or panic
in Serialis would validate marker visibility. Then the stock-start set can
test whether the `addEventSource` call returns. If the calibration produces
no distinct trap, silence from a stock-start run would be uninterpretable;
use a different marker instead. The current `.ios2731/Ramdisk/` holds the
working `boot-jit --serial` control.

### Device calibration: BRK is visible on Serialis

The operator returned the same `0x8030`/`0x04` `n104ap` phone to
usbliter8 pwnDFU and started Serialis session
`2026-12-27_17-03-35`. Its `capture.raw` was empty and marked Capturing
before upload. The start-NOP calibration set above was staged at
`.ios2731/Ramdisk/` with all 19 hashes rechecked; the working control was
preserved at
`.ios2731/sep-research/Ramdisk.control-before-return-trap-calibration/`.
`fw boot --work-dir .ios2731 --board n104ap` exited 0 after `bootx`.

The immutable 140,808-byte serial snapshot
`.ios2731/sep-research/serialis-return-trap-calibration.snapshot-panic.raw`
has SHA-256 `0fe0a7ad85f2fa5392a2d0abc4402ad869df2719d786d37b06bc92a32030e27f`.
At logical line 2373 it reports **`Break 0x0A13 instruction exception
from kernel. Panic (by design)`** at the marker PC. This is the expected
positive control: execution reached the instruction immediately after the
start-call NOP, and the BRK exception was visible through Serialis. It does
not test a real `addEventSource` return or live SEP behavior.

The tested calibration set was preserved at
`.ios2731/sep-research/Ramdisk.return-trap-control.device-tested/`.
The stock-start return-trap set was then staged at `.ios2731/Ramdisk/` and
all 19 hashes matched manifest
`a836206d94e7b6882dbf7c98bded313cf813c1a513f6e7ac5fcd34f878e45a06`.
That comparison boot tested whether the authenticated workloop call reached
the following instruction; its observed result is below.

### Device result: stock start did not reach the calibrated return trap

The operator returned the same `0x8030`/`0x04` `n104ap` phone to usbliter8
pwnDFU, continuing the `2026-12-27_17-03-35` Serialis capture. The staged
stock-start return-trap set was reverified against all 19 artifact hashes.
Its serial segment began at byte `141070`; `fw boot --work-dir .ios2731
--board n104ap` reached `bootx` and exited 0.

The immutable 144,387-byte segment
`.ios2731/sep-research/serialis-stock-start-return-trap.snapshot-120s.raw`
has SHA-256 `b9ea1b3b4d9c6a71fdd7def3c866d27e24de85e9bb430dc6dc696598b1937a31`.
Its last logical line (2517) contains the SEP trace timer. No more bytes
arrived for at least 136 seconds. There was no `Break 0x0A13`, other kernel
panic marker, `tzinit`, `backboardd`, or lockdown device. The structured
result is ignored `stock-start-return-trap-device-observation.json`.

The two signed return-trap kernels differ **only** at the four bytes of the
AKS start call in container range `0x214d9a4..0x214d9a7`: the calibration
NOPs it; this run retains `BLRAA X8,X16`. Both carry the identical BRK
immediately after that call, and every other boot artifact is hash-identical.
Because the calibration printed the distinctive trap, this stock-start run
did **not reach the instruction after the authenticated workloop call**.
The result strongly localizes the block to that call or earlier execution
on this path. It does not alone prove which lock, gate, or maintenance action
inside the call is waiting; a runtime stack or narrower marker is needed.

The exact failed set is preserved at
`.ios2731/sep-research/Ramdisk.stock-start-return-trap.stalled/`.
`.ios2731/Ramdisk/` is back to the verified `boot-jit --serial` control,
manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`,
with all 19 artifact hashes checked. This restores **host staging** only;
the phone still needs a new pwnDFU boot to return to normal operation.

### Return to the working control after the calibrated comparison

The operator again returned the same `0x8030`/`0x04` `n104ap` phone to
usbliter8 pwnDFU. The host reverified all 19 artifacts in `.ios2731/Ramdisk/`
against the `boot-jit --serial` control manifest above. In the continuing
`2026-12-27_17-03-35` Serialis capture, this run began at byte `286396`.
`fw boot --work-dir .ios2731 --board n104ap` reached `bootx` and exited 0.
The immutable 242,518-byte segment
`.ios2731/sep-research/serialis-control-after-return-trap.snapshot-success.raw`
has SHA-256 `53fc07beb29072dee174742d884168ddbcb3acd9c54a9dbeb7ddb0176ee78f21`.
Serial passes `tzinit`, `backboardd`, and `lockdownd` without a kernel-panic
marker. Lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and
`Activated`, all with exit 0. No erase, restore, or provisioning ran. The
working control remains staged at `.ios2731/Ramdisk/`.

The calibrated negative demonstrates that execution did not reach the
post-call instruction in the stock-start boot. It does **not** prove that
the stock run entered `BLRAA`: the next exact-input discriminator is a
distinct `BRK #0xA14` at the call instruction itself, retaining the existing
post-call `BRK #0xA13`. A visible A14 trap would establish callsite
reachability before investigating workloop lock contention, disabled-gate
sleep, or maintenance action. None of those internal waits has runtime
confirmation yet. The ignored static reports
`.ios2731/sep-research/aks-a13-add-event-source-nonreturn-24C101.md` and
`.ios2731/sep-research/A12_A13_AKS_START_AND_SEP_SILENCE_2026-12-27.md`
record the candidate paths and the fork's measured A12/A13 differences.

### Callsite entry marker prepared, host only

The exact-24C101 `boot-jit-aks-start-entry-trap` resolver adds one guarded
record to the failed stock-start return-trap plan: raw `0x214d960`
`BLRAA X8,X16` (`10 09 3f d7`) becomes `BRK #0xA14`
(`80 42 21 d4`). The existing post-call `BRK #0xA13` remains. The resolver
requires the complete clean `n104ap` kernel hash and size, the unique AKS
start sequence, exact BLRAA/LDRH preimages, and an executable mapping. The
focused release test executed **1 test, 0 failures, 0 skips**. Independent
replay verified all 136 records, full raw output SHA-256
`93e62c617702a67d6d6746187cf94597d5ac88c5f8f8560d017d6a7afd6bc7fd`,
and that all 135 base records were unchanged.

The new signed IMG4 SHA-256 is
`8f0d0e7f144d0a7a4f1f675a04535acb7ab4bc8c572a88b068a1eb314fc8aaab`.
It differs from the failed return-trap IMG4 only at container instruction
`0x214d9a4..0x214d9a7`; its embedded ticket matched the input ticket byte
for byte. The isolated research set is
`.ios2731/sep-research/Ramdisk.jit-aks-start-entry-trap.research/`, manifest
SHA-256 `a39235141c3fdddb55edd7a55ea01e574c8ff58e2466b547e68d99d68bd82c85`.
All 19 artifact hashes matched, and only `Kernelcache.img4` differed from the
failed return-trap set. At this stage it had **not** been booted. The working
`boot-jit --serial` control was preserved at
`.ios2731/sep-research/Ramdisk.control-before-entry-trap/` when this
research set was staged at `.ios2731/Ramdisk/`; both manifests and all 19
artifacts were reverified after staging.

The planned discriminator was a visible `Break 0x0A14`: it would prove
client start reached the indirect callsite before registration. An absent
A14 would shift investigation to earlier start setup. The observed result
is below.

### Device result: AKS start reaches the workloop callsite

The operator returned the same `0x8030`/`0x04` `n104ap` phone to usbliter8
pwnDFU, continuing the `2026-12-27_17-03-35` Serialis capture. The staged
entry-trap set was reverified against all 19 hashes. Its segment began at
byte `612276`; `fw boot --work-dir .ios2731 --board n104ap` reached `bootx`
and exited 0.

The immutable 144,104-byte segment
`.ios2731/sep-research/serialis-aks-start-entry-trap.snapshot-panic.raw`
has SHA-256 `ba2d997c4a330ce2cdfcfeb06ad934aa968cbe57a119ce7cc2fdd514b8da60c2`.
At logical line 2439, Serialis reports **`Break 0x0A14 instruction
exception from kernel. Panic (by design)`** at the AKS start callsite. The
post-call `Break 0x0A13` did not occur, as expected because A14 is first.
The structured result is in ignored
`aks-start-entry-trap-device-observation.json`.

This positive entry marker establishes that the stock AKS start path reaches
the `BLRAA X8,X16` instruction. The matched stock-call boot with a calibrated
post-call A13 marker never reached its next instruction over 136 seconds.
Together these observations confine missing progress to the authenticated
workloop call or its immediate effects. They do **not** identify which
internal wait or state transition is responsible; lock contention,
disabled-gate sleep, and maintenance action remain hypotheses.

The exact tested entry-trap set was preserved at
`.ios2731/sep-research/Ramdisk.entry-trap.device-tested/`. The verified
`boot-jit --serial` control is restored at `.ios2731/Ramdisk/`, manifest
SHA-256 `190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`,
all 19 artifact hashes checked. This is host staging; the device remains in
the designed panic state until the next pwnDFU control boot. No erase,
restore, or provisioning was run.

### Return to the working control after the A14 entry test

The operator returned the same `0x8030`/`0x04` `n104ap` phone to usbliter8
pwnDFU with Serialis still capturing. The host reverified all 19 artifacts
in the `boot-jit --serial` set at `.ios2731/Ramdisk/`. The new serial
segment began at byte `756380`; `fw boot --work-dir .ios2731 --board n104ap`
reached `bootx` and exited 0. The immutable 240,781-byte snapshot
`.ios2731/sep-research/serialis-control-after-entry-trap.snapshot-success.raw`
has SHA-256 `8fac48fd57f7c49e1e2fea8ba1352b57fee19305bfc81629b90ad172b2754fe1`.
Serial passed `tzinit`, `backboardd`, and `lockdownd` without a panic marker.
Lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and
`Activated`, all with exit 0. The device is operational on the working
control again. No erase, restore, or provisioning ran.

### Lock preflight prepared, host only

Bounded disassembly in ignored
`.ios2731/sep-research/aks-a13-client-lock-preflight-24C101.md` identifies
`IOWorkLoop::tryCloseGate` at raw `0x3971e80`. It returns W0=0 when its
recursive lock is busy and W0=1 when acquired or recursively owned. The
exact-24C101 `boot-jit-aks-start-lock-probe` plan keeps the calibrated
post-call `BRK #0xA13` and replaces only the client callsite `BLRAA X8,X16`
at raw `0x214d960` with a direct, range-checked `BL` to that function.
The callsite already holds the provider workloop in X0. The BRK panic's
saved X0 can report the result. This terminal probe does **not** register
the client event source or establish where the original call waits.

The focused release test executed **1 test, 0 failures, 0 skips** after a
test-only compile assertion was corrected. Independent replay verified all
136 records, with 135 base records unchanged, the direct BL targeting raw
`0x3971e80`, and the entire 68,091,904-byte raw output SHA-256
`6e44b45030c839db08c44ae5d242158a1261091197328a9b430da1ce0b55c90a`.
The signed IMG4 SHA-256 is
`b03a94d06f0420426b912a864e70b312283a7f26f9a50136413555a0abf3c99a`;
its embedded ticket matched the input ticket byte for byte. Against the
failed stock-start return-trap IMG4, only the four-byte call instruction at
container `0x214d9a4..0x214d9a7` differs.

The isolated set is
`.ios2731/sep-research/Ramdisk.jit-aks-start-lock-probe.research/`,
manifest SHA-256
`34cb2a05234d6d14ac8ed6d9c263e1f5bcaed6ad1da23c2d88b2254355e48492`.
All 19 artifact hashes match and only `Kernelcache.img4` differs from the
failed stock-start return-trap set. It has **not** been booted. The working
control was preserved at
`.ios2731/sep-research/Ramdisk.control-before-lock-probe/` when this
research set was staged at `.ios2731/Ramdisk/`; both sets and all 19
artifact hashes were reverified after staging. The running phone remains
on the previously booted working control.

### Device result: client workloop lock is contended at registration

The operator returned the same `0x8030`/`0x04` `n104ap` phone to usbliter8
pwnDFU with Serialis still capturing. The staged lock-probe set was
reverified against all 19 hashes. Its serial segment began at byte
`1016884`; `fw boot --work-dir .ios2731 --board n104ap` reached `bootx`
and exited 0.

The immutable 148,318-byte segment
`.ios2731/sep-research/serialis-aks-start-lock-probe.snapshot-panic.raw`
has SHA-256 `252f74483c5b0cfce73d5e038ae900b2713498fd328ca5bbf294873304b283db`.
At logical line 2489 Serialis reports **`Break 0x0A13 instruction exception
from kernel. Panic (by design)`**. The saved register dump reports
**`x0=0x0000000000000000`**. The direct `tryCloseGate` call at the AKS
client callsite therefore observed the provider workloop's recursive lock
as contended at that instant. The structured result is ignored
`aks-start-lock-probe-device-observation.json`.

This is runtime evidence for a contended lock at the measured callsite.
Together with entry A14 positive and post-call A13 negative, it makes the
`addEventSource` `closeGate` wait a strong candidate for the stock stall.
It does **not** prove the unmodified call entered that exact wait on every
boot, identify the lock owner, or establish a live SEP path. The provider
timer and command-gate routes to command `0x2f` are static owner candidates
in ignored
`.ios2731/sep-research/AKS_PROVIDER_WORKLOOP_OWNER_CANDIDATES_24C101.md`;
neither has a runtime owner trace.

The tested lock-probe set is preserved at
`.ios2731/sep-research/Ramdisk.lock-probe.device-tested/`. The verified
`boot-jit --serial` control is restored at `.ios2731/Ramdisk/`, manifest
SHA-256 `190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`,
all 19 artifact hashes checked. This is host staging; the device remains in
the designed panic state until the next pwnDFU control boot. No erase,
restore, or provisioning was run.

### Return to the working control after the lock probe

The operator returned the same 24C101 `n104ap` iPhone 11 to usbliter8
pwnDFU with the same Serialis capture. The host reverified the 19 artifacts
in `.ios2731/Ramdisk/`, then `fw boot --work-dir .ios2731 --board n104ap`
reached `bootx` and exited 0. The serial segment began at byte `1165202`.
Its private snapshot,
`.ios2731/sep-research/serialis-control-after-lock-probe.snapshot-success.raw`,
is 239,011 bytes with SHA-256
`5896529a6df0c56b5dbf2671202c8535b972ef447e988b5771c5fbba1344bcd8`.
It contains `tzinit`, `backboardd`, and `lockdownd` progress without a panic
marker. Lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and
`Activated`. A subsequent read-only lockdown query returned the same four
values. The phone is running the known-good control. No erase, restore, or
provisioning ran.

### Lock-owner snapshot prepared, host only

The next terminal diagnostic is `boot-jit-aks-start-lock-owner-probe`.
It replaces four instructions at the measured AKS client registration
callsite to load the provider workloop lock, its owner thread pointer, and
the current thread pointer before `BRK #0xA19`. The mechanism, exact words,
source instruction evidence, and interpretation limits are in ignored
`.ios2731/sep-research/aks-a13-lock-owner-probe-24C101.md`. This captures
one point in a new boot; it does not show the owner's stack or prove that the
stock `addEventSource` waits on that lock.

The focused release resolver test passed 1 test, 0 failures, 0 skips.
Independent replay checked all 138 records against the clean 24C101 raw
kernel: 134 base records were unchanged; the four new records cover only
raw `0x214d960..0x214d96f`. The 68,091,904-byte output raw kernel has
SHA-256 `63b9343d045b4d62a789624658507d42b31f761d6c6c47a411fc9688c264a615`.
The signed IMG4 SHA-256 is
`94564ef84484801e323b1ab88e3d33ca4e2fb1cf2aa1ddb0f61365ffb756dbbc`;
its embedded ticket matched the input ticket byte for byte. Against the
stock-start signed IMG4, only the 16 bytes at container
`0x214d9a4..0x214d9b3` differ.

The isolated set is
`.ios2731/sep-research/Ramdisk.jit-aks-start-lock-owner-probe.research/`,
manifest SHA-256
`b8b9f2d36b271a9035947a6864e0e913f35fda085a74a1ba88484c7185a81b35`.
All 19 artifact hashes match; only `Kernelcache.img4` differs from the
stock-start set. This set has not been booted. It was cloned to
`.ios2731/Ramdisk/` for the next operator-directed pwnDFU test; its 19 hashes
and manifest were reverified after staging. The working `boot-jit --serial`
control was preserved and reverified at
`.ios2731/sep-research/Ramdisk.control-before-owner-probe/`, manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
Host staging does not change the phone, which remains booted on that control.

### Device result: another thread owns the lock at the client callsite

The operator returned the same 24C101 `n104ap` iPhone 11 to usbliter8
pwnDFU with the same Serialis capture. `irecovery -q` reported CPID `0x8030`,
BDID `0x04`, `MODE=DFU`, `PWND=usbliter8`, `iPhone12,1`, and `n104ap`.
The staged owner-probe set passed all 19 artifact hashes and its manifest
hash before upload. `fw boot --work-dir .ios2731 --board n104ap` exited 0;
the new serial segment began at byte `1423360`.

The immutable 149,883-byte segment
`.ios2731/sep-research/serialis-owner-probe.snapshot-panic.raw` has SHA-256
`b4825f41d0ef06fa3b79c382b65c52a6e4b0d8371225141833d06c3a57a6936e`.
At logical line 2545, Serialis reports the expected **`Break 0x0A19` panic**.
The saved PC equals the patched AKS client instruction address after adding
the panic's **KernelCache slide**. The panic's separate Kernel slide is
`0x8000` different and must not be used for this mapping. Saved X8, X0,
and X1 are all nonzero. X1 equals the panic's `aidearlyboot` thread pointer;
X0, read from the recursive lock owner field, differs from X1. The X0
pointer appears nowhere else in this panic snapshot, so the owner's stack
and identity remain unknown. The exact values and the corrected slide
check are retained only in ignored
`.ios2731/sep-research/aks-start-lock-owner-probe-device-observation.corrected.json`.

This is runtime evidence that a different kernel thread owns the provider
workloop lock when the AKS client reaches registration on this boot. It does
not yet identify why that thread holds the lock or prove the exact wait path
inside an unmodified `addEventSource` call. The terminal probe deliberately
prevents gate registration and panics. The tested set is preserved at
`.ios2731/sep-research/Ramdisk.owner-probe.device-tested/`; the verified
`boot-jit --serial` control is restored at `.ios2731/Ramdisk/`, with all 19
hashes checked. The phone remains in the diagnostic panic state until a
subsequent pwnDFU control boot. No erase, restore, or provisioning ran.

The same panic snapshot reports `** Stackshot Succeeded ** Bytes Traced
42059 (Uncompressed 120480) **` at logical line 2655. UART prints only the
panicked thread's backtrace; the report does not expose the other thread's
stack inline. After the control return boot, the next read-only check is
whether the saved panic report is available through the device crash-report
service and contains a recoverable all-thread stackshot. Use a targeted copy
that keeps the report on the device; do not infer owner PCs from this status
line alone.

Bounded 24C101 disassembly in ignored
`.ios2731/sep-research/AKS_THREAD_CONTEXT_ACCESSOR_24C101.md` confirms the
panic path issued a stackshot request and advanced the panic-buffer cursor
after success. It does not prove next-boot persistence or crash-service
retrieval. The panic's owner pointer has no TID in the UART snapshot. If a
retrieved stackshot has thread pointers, the existing A19 result may identify
its stack directly. If it has only TIDs, a later guarded client-only probe
could read `thread_t+0x4d0`, the TID field verified in this build's panic
printer, and correlate it with a same-boot stackshot. No such new probe is
implemented or booted. The immediate step remains the control boot followed
by a read-only panic-report retrieval check.

### Return to control and attempted A19 panic retrieval

The operator again returned the same 24C101 `n104ap` phone to usbliter8
pwnDFU with the same Serialis capture. `irecovery -q` reported CPID `0x8030`,
BDID `0x04`, `MODE=DFU`, `PWND=usbliter8`, `iPhone12,1`, and `n104ap`.
All 19 `boot-jit --serial` control artifacts and the manifest hash were
reverified at `.ios2731/Ramdisk/`. `fw boot --work-dir .ios2731 --board n104ap`
exited 0. The new serial segment began at byte `1573243`; the immutable
237,116-byte success snapshot
`.ios2731/sep-research/serialis-control-after-owner-probe.snapshot-success.raw`
has SHA-256
`b7e2ce07abd9783d6e440fe707aba0af14c8966fe63c9bc6096e15ac95dcb108`.
It shows `tzinit`, `backboardd`, and `lockdownd` with no panic marker.
Lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and
`Activated`. The phone is operational on the verified control. No erase,
restore, or provisioning ran.

The read-only crash-service listing contained no `panic` report. Triggering
the service's normal report-mover flush added one unrelated 357-byte `.ips`
file; four subsequent listings still contained no panic report.
`idevicecrashreport --keep --filter panic` copied zero files. A direct
read-only SSH search found no panic/stackshot-named file among 38 files under
`/var/mobile/Library/Logs/CrashReporter`, no A19/panic text in the eight
files under the osanalytics `DiagnosticReports` directory, and no file in
`/private/var/db/DumpPanic`. A bounded filename search under
`/private/var` found only a panic-log breadcrumb and boot-state marker files,
not the A19 report. Raw listings and command output are ignored under
`.ios2731/sep-research/`; no report was removed from the device.

Therefore the 42,059-byte stackshot generated during A19 is **not retrievable
through the checked crash-service or filesystem paths after this pwnDFU
return**. This does not prove the panic buffer was never persisted or rule out
another retrieval channel. The owner-thread stack remains unverified. The
next diagnostic should use a same-boot client-scoped observation that does
not depend on retrieving a panic report after pwnDFU.

### Owner-versus-workloop-worker probe prepared, host only

Bounded 24C101 disassembly in ignored
`.ios2731/sep-research/AKS_OWNER_VS_WORKLOOP_THREAD_24C101.md` establishes
that the workloop stores its worker `thread_t` at workloop+`0x30`: the
thread-start helper writes that field, a workloop method compares it with
`TPIDR_EL1`, and the worker clears it on exit. The prior A19 client-site
probe reads the gate lock from workloop+`0x10` and its owner from lock+`0x18`.
The research-only `boot-jit-aks-start-owner-vs-worker-probe` plan replaces
the four stock AKS client callsite words at raw `0x214d960..0x214d96f`
with loads of the lock owner into X8 and worker into X1, then terminal
`BRK #0xA1C`. It never executes client gate registration. Equal, nonzero
X8/X1 would identify the worker as lock owner at that instant; inequality
would exclude the stored worker. Neither result identifies the owner's
callback, wait reason, or live SEP behavior.

The focused release fixture test passed **1 test, 0 failures, 0 skips**.
Independent replay checked all 138 patch records against the clean
24C101 raw kernel: 134 base records were identical; the four new records
had exact preimages, were in bounds and nonoverlapping, and reproduced the
entire 68,091,904-byte output, SHA-256
`800d97f0e3e1ffd25f022147d989d8b47ddcea408f5437523323731dc2896bf6`.
Against the A19 raw kernel, six changed bytes lie within the three differing
client instructions. The signed IMG4 is 68,101,832 bytes, SHA-256
`677924d3db5a4992d87a0a342d32e3a0fdffa063c2359b557e1aa4bd9ae14075`;
the embedded APTicket matches the input byte for byte. Against the A19
signed IMG4, the same six changed bytes are confined to container offsets
`0x214d9a8..0x214d9b0`.

The isolated set at
`.ios2731/sep-research/Ramdisk.jit-aks-start-owner-vs-worker-probe.research/`
has manifest SHA-256
`7181d77917dabf726ce296440c6cc366ba83bbad0090f3bf955269325711ad0e`.
All 19 artifact hashes match, and only `Kernelcache.img4` differs from the
device-tested A19 set. A copy is staged at `.ios2731/Ramdisk/`; its manifest
and all 19 artifact hashes were reverified after staging. The known-good
`boot-jit --serial` control is preserved and reverified at
`.ios2731/sep-research/Ramdisk.control-before-owner-vs-worker-probe/`.
This A1C set has **not** been booted. The phone remains normally booted on
the prior working control; no erase, restore, or provisioning ran.

### Device result: lock owner is neither the workloop worker nor aidearlyboot

The operator returned the same 24C101 `n104ap` phone to usbliter8 pwnDFU
with the same Serialis capture. `irecovery -q` again reported CPID `0x8030`,
BDID `0x04`, `MODE=DFU`, `PWND=usbliter8`, `iPhone12,1`, and `n104ap`.
The A1C set passed its manifest and all 19 artifact hashes before upload.
`fw boot --work-dir .ios2731 --board n104ap` exited 0; the serial segment
began at byte `1854418`.

The immutable 132,600-byte segment
`.ios2731/sep-research/serialis-owner-vs-worker.snapshot-panic.raw` has
SHA-256 `735e9ce77a6a8be42fafa8c0b70d29aa09493e976cb1d30dc310fa3c8115d348`.
At logical line 2085, Serialis reports the expected **`Break 0x0A1C`**
panic. Its saved PC equals the patched client instruction after adding the
KernelCache slide. Saved X0 (workloop), X1 (stored workloop worker), and X8
(recursive-lock owner) are all nonzero. X8 differs from X1 and from the
panicked `aidearlyboot` thread; X1 also differs from that thread. Exact
pointer values remain only in ignored
`.ios2731/sep-research/aks-owner-vs-worker-device-observation.json`.

This identifies a **third thread** as lock owner at the client callsite in
this boot. It excludes the stored workloop worker as current owner at that
instant. It does not identify the third thread, prove how long it holds the
lock, or prove the original `addEventSource` entered the wait path. The
terminal A1C probe did not execute that call. The tested set is preserved at
`.ios2731/sep-research/Ramdisk.owner-vs-worker.device-tested/`. The verified
`boot-jit --serial` control has been restored to `.ios2731/Ramdisk/` and all
19 hashes were checked again. This is host staging; the device remains in
the designed panic state until a subsequent pwnDFU control boot. No erase,
restore, or provisioning ran.

### Return to the working control after A1C

The operator returned the same 24C101 `n104ap` phone to usbliter8 pwnDFU
with the same Serialis capture. The host reverified all 19 artifacts in the
`boot-jit --serial` control at `.ios2731/Ramdisk/` and its manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
`fw boot --work-dir .ios2731 --board n104ap` exited 0. The new serial
segment began at byte `1987018`; its 233,020-byte immutable snapshot
`.ios2731/sep-research/serialis-control-after-A1C.snapshot-success.raw`
has SHA-256
`f122b1486e3c2fdfe8016cde6e7f7c12f5818993b90386eea608409d0faa8d15`.
It shows `tzinit`, `backboardd`, and `lockdownd` without a panic marker.
Lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and
`Activated`. The phone is operational on the working control. No erase,
restore, or provisioning ran.

### Provider-queue-worker comparison prepared, host only

Bounded 24C101 analysis in ignored
`.ios2731/sep-research/AKS_THIRD_THREAD_OWNER_24C101.md` identifies a
separate provider queue-drain `thread_t` at provider+`0x1a8`. The thread
creation helper stores it there, and the queue callback reads that field.
This is distinct from the workloop worker excluded by A1C. The research-only
`boot-jit-aks-start-owner-vs-provider-worker-probe` plan replaces five
instructions at the unique AKS client callsite, raw
`0x214d960..0x214d973`, to put the lock owner in X8, that provider thread
in X1, and trap with `BRK #0xA1D`. Equality would identify the provider
queue thread as owner at the snapshot; it would **not** identify a queued
command type or show a SEP request. Type 1 and type 5 both use the provider
gate action path. The probe is terminal and does not register the client
gate.

The focused release fixture test passed **1 test, 0 failures, 0 skips**.
Independent replay checked 139 records against the clean 24C101 raw kernel:
134 base records were identical; the five new records had exact preimages,
were in bounds and nonoverlapping, and reproduced the entire 68,091,904-byte
output, SHA-256
`c02a918326f5c7599f003aeed0da5ae93f6e3a88b5cdd8f4344742eb438a16ce`.
Against the A1C raw kernel, ten changed bytes lie within the three changed
client words and the new fifth word. The signed IMG4 SHA-256 is
`4fbfac8fdd3ebac1ab02b220208a4b397e927cb906b57b59bead7aa8acbb22f5`;
its embedded APTicket matches the input byte for byte. Against A1C's signed
IMG4, only ten bytes in container `0x214d9ac..0x214d9b7` differ.

The isolated set at
`.ios2731/sep-research/Ramdisk.jit-aks-start-owner-vs-provider-worker-probe.research/`
has manifest SHA-256
`45a98b57dd5de06528087005167c5a1529c2610d87f1b90b109efa6a89be9a4e`.
All 19 artifact hashes match; only `Kernelcache.img4` differs from the
device-tested A1C set. A copy is staged at `.ios2731/Ramdisk/`, with all 19
hashes and its manifest reverified after staging. The working control is
preserved and reverified at
`.ios2731/sep-research/Ramdisk.control-before-A1D/`. This A1D set has
**not** been booted. The phone remains normally booted on the working
control; no erase, restore, or provisioning ran.

### Device result: provider queue thread is also not the lock owner

The operator returned the same 24C101 `n104ap` phone to usbliter8 pwnDFU
with the same Serialis capture. `irecovery -q` reported CPID `0x8030`,
BDID `0x04`, `MODE=DFU`, `PWND=usbliter8`, `iPhone12,1`, and `n104ap`.
The A1D manifest and all 19 artifact hashes matched before upload.
`fw boot --work-dir .ios2731 --board n104ap` exited 0; the new serial
segment began at byte `2261956`.

The immutable 150,034-byte segment
`.ios2731/sep-research/serialis-A1D.snapshot-panic.raw` has SHA-256
`b2b988a52b006684d0b24a98d7a2c037b8eee49e74fa302ea91acabef2145378`.
At logical line 2514, Serialis reports the expected **`Break 0x0A1D`**
panic. Its saved PC matches the fifth patched client instruction after
applying the KernelCache slide. Saved X0 (workloop), X1 (provider queue
thread), and X8 (recursive-lock owner) are all nonzero. X8 differs from X1
and from the panicked `aidearlyboot` thread; X1 also differs from that
thread. The pointer values are retained only in ignored
`.ios2731/sep-research/aks-A1D-device-observation.json`.

The provider queue thread is therefore **not** the lock owner at this
client-site snapshot. A1C separately excluded the workloop worker on its
own boot. These comparisons do not identify the other thread or prove it
holds the gate throughout the unmodified `addEventSource` call. A1D is
terminal and does not execute that call. The tested A1D set is preserved at
`.ios2731/sep-research/Ramdisk.A1D.device-tested/`; the verified
`boot-jit --serial` control is restored at `.ios2731/Ramdisk/`, with all
19 hashes checked. The phone remains in the designed diagnostic panic
state until a subsequent pwnDFU control boot. No erase, restore, or
provisioning ran.

Bounded host follow-up in ignored
`.ios2731/sep-research/AKS_EXTERNAL_LOCK_OWNER_24C101.md` found ten direct
callers of the AKS gate `runAction` import stub within raw
`0x2140000..0x2180000`. Only the queue dispatch at `0x2149518` and a
client-side route at `0x214da3c` have fully traced provider-gate provenance
in that slice. The gate's run-action path calls `IOWorkLoop::closeGate`
before invoking its action, so an external caller can own the measured
lock. No caller was observed executing at the A1D snapshot, and no exact
owner task/name/stack accessor has been verified. This scan does not
justify changing a gate caller or the SEP path yet.

### Return to the working control after A1D

The operator returned the same 24C101 `n104ap` iPhone 11 to usbliter8
pwnDFU with the same Serialis capture. `irecovery -q` reported CPID
`0x8030`, BDID `0x04`, `MODE=DFU`, `PWND=usbliter8`, `iPhone12,1`, and
`n104ap`. The `boot-jit --serial` control at `.ios2731/Ramdisk/` passed
its manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`
and all 19 artifact hashes before upload. `fw boot --work-dir .ios2731
--board n104ap` exited 0. The serial segment began at byte `2411990`;
its immutable 231,004-byte success snapshot
`.ios2731/sep-research/serialis-control-after-A1D.snapshot-success.raw`
has SHA-256
`18e7f6d4b54873f61aff2719d6fa52cdf5517b2d8045e5d75c93ade25d7bc8ff`.
It shows `tzinit`, `backboardd`, and `lockdownd` without a panic marker.
Lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and
`Activated`. The phone is operational on the verified control. No erase,
restore, or provisioning ran.

### Exact-build owner process field chain, host only

Bounded 24C101 kernel analysis in ignored
`.ios2731/sep-research/AKS_OWNER_THREAD_IDENTITY_24C101.md` established
`thread_t+0x408 -> thread_ro` from two independent checked getters.
Real callers distinguish `thread_ro+0x18 -> proc_t` from
`thread_ro+0x28 -> task_t`; a process-facing caller reads `proc_t+0x60`
as a PID field and special-cases the kernel process to PID 0. An earlier
tentative label of `thread_ro+0x18` as task was corrected before any patch.

This gives a possible client-only owner-process probe, but it has **not**
been implemented or booted. The owner can release the lock while the probe
dereferences its thread pointer. A kernel-process result requires the
special-case comparison before treating `proc+0x60` as semantic PID 0.
Process identity would narrow the owner class; it would still not give its
kernel stack or prove which gate action holds the lock. A one-boot design
that also samples the known panicked thread for calibration is under host
review.

### Same-boot owner/current process probe prepared, host only

The exact-24C101 `boot-jit-aks-start-owner-pid-probe` is now implemented as a
research-only plan. At the unique AKS client start call it replaces ten
guarded instructions at raw `0x214d960..0x214d987`. The sequence follows
`workloop+0x10 -> lock+0x18 -> owner thread_t+0x408 -> thread_ro+0x18 ->
proc_t+0x60`, samples the current thread through `TPIDR_EL1` and the same
process chain, then traps with `BRK #0xA1E`. The clean image size and SHA-256,
unique semantic client site, executable span, and every original instruction
are required. The branch join at `0x214d988` remains untouched. The full
instruction design and its race/interpretation limits are recorded in ignored
`.ios2731/sep-research/AKS_OWNER_PID_SINGLE_BOOT_DESIGN_24C101.md`.

`swift test -c release --filter
KernelLiveSEPResolverTests/test24C101AKSOwnerPIDProbeIsTenGuardedClientInstructions`
passed **1 test, 0 failures, 0 skips** with the private clean input.
`swift build -c release` exited 0. `liter8 apply kernel
boot-jit-aks-start-owner-pid-probe` produced 144 records. Independent replay
against the 68,091,904-byte clean raw image checked every preimage, bounds and
nonoverlap, confirmed that all 134 base records were unchanged, and reproduced
the entire extracted output, SHA-256
`c34020f1c35824b8895c2fabcc5731c2574100b17396feccf51d8b0808c98f75`.
The ten new original/replacement words matched the separately assembled
design. Relative to A1D, all 29 changed raw bytes lie within the client span
`0x214d968..0x214d987`; the first two probe instructions are identical to
A1D's owner loads. The host replay receipt is ignored at
`.ios2731/sep-research/aks-A1E-host-verification.json`.

The new IM4P retains the clean input's `krnl` fourcc, description and
68,091,904-byte payload. Its SHA-256 is
`fa4d0c2c5bd4cf7dfa7a66d9082b5636cbdf9700a8d4201f3d2c7eb50cc527cb`.
The ticket-bearing IMG4 is 68,101,832 bytes, SHA-256
`9987473669ed1f2a4057c85c9f9bed0ca9181f9a8855dc76faa70111dbfc930c`;
the extracted embedded ticket matched the input byte for byte. Compared with
A1D's signed kernel, only the same 29 payload bytes differ, at container
`0x214d9ac..0x214d9cb` (raw-to-container delta `0x44`).

An isolated 19-artifact set is verified at
`.ios2731/sep-research/Ramdisk.jit-aks-start-owner-pid-probe.research/`,
manifest SHA-256
`5a135d985a463eb9ad00805f14e4564cac9a6eea47f9cc4430192dcfa842af04`.
Only `Kernelcache.img4` differs from the device-tested A1D set. A copy is
staged at `.ios2731/Ramdisk/`, with its manifest and all 19 artifact hashes
reverified. The working `boot-jit --serial` control was preserved and its 19
hashes reverified at `.ios2731/sep-research/Ramdisk.control-before-A1E/`.
The phone is normally booted and answered through lockdown as `iPhone12,1`,
iOS `27.3.1`, build `24C101`. **A1E has not been booted.** It is a terminal probe, so an
expected marker would panic rather than complete AKS registration. A valid
result requires current W0 to match the panic header's current-process PID
before treating owner W1 as a raw PID field. A kernel-process result still
needs the kernel-process special case, and any fault before the marker is
inconclusive. Even a calibrated process identity does not identify the
owner's stack or prove the precise gate action. No erase, restore, provisioning
or device action ran during this host preparation.

### Host checkpoint: working control restored after A1E preparation

A1E remains **unbooted**. Before committing this research checkpoint, the
host verified the A1E manifest and all 19 artifacts at `.ios2731/Ramdisk/`
and the 19-artifact `boot-jit --serial` backup at
`.ios2731/sep-research/Ramdisk.control-before-A1E/`. The staged A1E set was
preserved at `.ios2731/sep-research/Ramdisk.A1E.prepared-unbooted/`, and the
working control was moved back to `.ios2731/Ramdisk/`. Both manifests and all
19 artifact hashes were reverified after the move. Their manifest SHA-256
values remain `5a135d985a463eb9ad00805f14e4564cac9a6eea47f9cc4430192dcfa842af04`
for A1E and `190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`
for the control. A read-only lockdown query still returned `iPhone12,1`,
iOS `27.3.1`, build `24C101`. No device boot, erase, restore, or provisioning
ran for this host checkpoint.

### Pre-commit host verification

With temporary files directed under ignored `.ios2731/sep-research/tmp/`,
`swift test -c release --filter KernelLiveSEPResolverTests` used the private
clean 24C101 raw kernel and exited 0: **13 tests, 0 failures, 0 skips**.
The exact-24C101 `normal-sep` DeviceTree release test exited 0: **1 test,
0 failures, 0 skips**. The project venv's `Tests/python-workflow-tests.py`
exited 0: **91 tests, 0 failures, 2 skips**. The logs remain ignored under
`.ios2731/sep-research/`. These are host results; they add no A1E device
observation or live SEP proof. `make check` was not run at this checkpoint.

### Host trace after A1E preparation: registration and provider gate

Read-only Kuna analysis used the clean 24C101 `n104ap` raw kernel (SHA-256
`4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1`)
and its `com.apple.driver.AppleSEPKeyStore` and `com.apple.kernel` fileset
entries. Raw offsets below map to unslid VA by adding `0xfffffff007004000`.
The bounded kernel export is ignored at
`.ios2731/sep-research/kuna-aks-gate-24C101/`. No device action ran.

| Raw site | Instruction and ABI evidence |
| --- | --- |
| `0x214d960` | Client `start` calls workloop vtable `+0xa0` via `BLRAA X8,X16`; X0 is the provider workloop and X1 is the new client command gate. The slot points to raw `0x397239c`. |
| `0x39723c4..0x397240c` | The workloop method loads its control gate from workloop+`0x20`, passes command 0 in X1 and client gate in X2, then dispatches gate vtable `+0xe0`. A pre-dispatch source/thread policy branch at `0x3972410..0x39724c8` is present; its runtime branch is unknown. |
| `0x3976300`, `0x39760e0` | The actual control-gate vtable `+0xe0/+0xe8` resolves to `runCommand`/`runAction`. The former loads the signed action from gate+`0x20`. The latter loads workloop from gate+`0x30`, calls workloop vtable `+0xe0` at `0x3976158`, then invokes the action at `0x39761a8`. The workloop slot points to `closeGate` at raw `0x3971ed0`. |
| `0x3971ee0..0x3971f40` | `closeGate` loads lock from workloop+`0x10`, compares owner at lock+`0x18` with `TPIDR_EL1`, and attempts `CASA X8,X9,[lock+0x8]` at `0x3971f00`. Nonzero prior state branches at `0x3971f08` to `0x3971f30`; X0=lock, X1=current `thread_t`, W2=0 at the call to wait helper raw `0x3235e14` at `0x3971f3c`. This is a static contention wait edge. |
| `0x397321c`, `0x397276c` | Workloop initialization supplies this maintenance action. Its command-0 add path retains and chains the source. The client's command-gate `setWorkLoop` target at raw `0x397654c` stores a nonnull workloop at gate+`0x30`, with no sleep on that path. |

The control gate's init writes enabled byte 1 at gate+`0x28` (raw
`0x39763e4`), but `runAction` can later sleep on that byte at raw
`0x3976248`. The evidence does not show whether stock client registration
enters the contended `closeGate` branch, the disabled-gate sleep, or the
pre-dispatch policy branch.

The provider queue's type-5 route at raw `0x2149344..0x2149518` enters
action `0x2149fdc`. Its helper sets W1=`0x2f` at `0x217a50c` and calls
a **provider gate wrapper** at `0x2143820`, which reaches a send/reply
routine at `0x2147c68`. The caller at raw `0x2143b64` passes `0x2143820`
in X0, which raw `0x216ad20` copies to X22. Thus `BLRAA X22,X17` at
`0x217a514` is not a direct SEPOS transport call. The response wait helper
at raw `0x21491cc`
uses gate slot `+0x110` -> raw `0x3975de8` -> workloop slot `+0x110` ->
raw `0x3971b84`. The endpoint wait uses gate slot `+0x100` -> raw
`0x3975ec4` -> workloop slot `+0xf0` -> raw `0x3971e34`. Workloop `0x3971b84`
clears lock recursion `+0x20` and owner `+0x18` at `0x3971ba4..0x3971ba8`,
calls a sleep helper, then restores them at `0x3971bb8..0x3971bc0`.
Workloop raw `0x3971e34` does the same at `0x3971e54..0x3971e70`.
This weakens the hypothesis that the type-5 thread owns the measured lock
throughout a response wait; it does not rule out ownership before or after
sleep. A1D excluded the queue worker only at its terminal snapshot.

The bounded direct-call inventory for the provider gate's run-action stub
`0x217fa98` has ten AKS sites in raw `0x2140000..0x2180000`. The following
additional sites resolve to these signed actions; these are static routes,
not observations of the A1D owner:

| Run-action call | Gate provenance and action | Traced effect while the gate is held |
| --- | --- | --- |
| `0x214152c` | Endpoint callback type 3 -> provider+`0x180`; action `0x21464ac` | Calls `0x2146344`, which can issue the Mach send described below. |
| `0x21438a8` | Global provider+`0x180`; action `0x2147c4c` | Enters SKS send/reply `0x2147c68`; an endpoint virtual send precedes its lock-releasing response sleeps. |
| `0x2145558` | Global provider+`0x180`; action `0x2174b20` | Parses/copies cached message data and calls `0x2143298` -> `0x216f64c`; no explicit sleep in the traced slice. |
| `0x21498a0` | Global provider+`0x180`; action `0x2149fb8` | Calls `0x2143b64` -> `0x2143820` -> the same SKS send/reply route. |
| `0x214a4a0` | Provider+`0x180`; action `0x214a538` | Shutdown state, timer, and gate-wake operations; no explicit sleep in the traced slice. |
| `0x2158ba8` | Client+`0xd8` provider -> gate+`0x180`; action `0x21466ec` or `0x21466a8` selected by W3 | Stores client references, with an optional Mach send; no explicit local wait. |

Other reachable actions remain unassigned to the observed owner. Client
stop at raw `0x214da3c` uses action `0x2146748`, which clears and releases
provider references without an explicit wait in this trace. Provider raw
`0x214256c` uses action `0x21464ac` then `0x2146344`; the latter can call
an imported Mach send when provider+`0xd0` is nonzero. A separate
`sep-endpoint,sks` registrar at raw `0x2176ce8` installs callback `0x2148d98`.
For message type 7, that callback loads provider gate+`0x180` at
`0x2148ea8`, signs action `0x214614c`, and calls gate `runAction` at
`0x2148f0c`. The action calls the same imported send API via stub `0x2180088`
with X0=0, W1=8, X2=a stack descriptor. The import slot at raw `0xeea968`
rebases to kernel raw `0x3226b8c`, which places the descriptor in X5, sets
X2=`0x2000050001`, W3=0, and X4=0, then tail-calls raw `0x3226958`. That path
builds a Mach message and reaches raw `0x31f762c` -> `0x31f8324`
(`ipc_mqueue_send`). The latter copies X2 to X23 at raw `0x31f8348`; at raw
`0x31f83f8`, `TBNZ W23,#0x10` bypasses the ordinary full-queue wait branch
because option bit 16 is set. No reply receive appears in this wrapper. Type
3 reaches the other send action. Neither action has a local sleep or
client-start call. The send's other paths and both callbacks' execution at
the stall remain unproved. No owner stack, action
identity, or unmodified client `closeGate` wait has been observed.

#### Gate-held lazy SKS endpoint wait: concrete candidate

The `0x21438a8` action `0x2147c4c` tails into SKS send/reply raw
`0x2147c68` while the provider action owns the workloop gate. At raw
`0x2147ca0`, send/reply calls lazy endpoint accessor `0x2148ca4` **before**
either lock-releasing `commandSleep`. The accessor loads provider+`0x160`
at raw `0x2148cc8`. If it is null and readiness check `0x2148b54` passes,
raw `0x2148cfc` calls `0x2176ce8` with X0=provider and
X1=provider+`0x160`. That function creates a matching object for
`"sep-endpoint,sks"` at raw `0x2176d18..0x2176d24`, sets X1=`-1` at
`0x2176d30`, and calls import stub `0x217fd18` at `0x2176d34`.
The import slot raw `0xeea7b0` rebases to kernel raw `0x39498e0`, which
sets X2=0 and enters raw `0x393a0e8`. At its unslid VA
`0xfffffff00a93e224`, `CMN X23,#1` selects the unlimited-timeout branch;
raw `0x393a308..0x393a328` releases that service wait's own recursive
lock and calls sleep raw `0x323c528`. It does **not** call the provider
workloop's `commandSleep` or release its lock. A missing endpoint can
therefore leave a provider action holding the AKS workloop gate while it
waits for service publication. This is a static, reachable gate-held wait
candidate, not proof that it executed in the stalled boot.

The readiness check requires provider+`0x1f0` to be zero and either a true
`sep-booted` property or nonzero `/chosen/sepfw-load-at-boot`. The captured
stock-start UART reports
`/chosen/sepfw-load-at-boot = 0x1`, `AppleSEPKeyStore` `_sep_enabled = 1`,
and later `SEP accepted IMG4` before the last SEP trace timer. It has no
post-call A13 and no direct log of provider+`0x160`, service-wait entry,
or the owner stack. These lines support the prerequisite for the readiness
check, but do not prove the endpoint was absent or this action owned the
gate. The endpoint virtual send after lookup resolves through
`AppleSEPEndpoint` vtable+`0xe8` raw `0x218ddc0` to `AppleSEPManager`
vtable+`0x568` raw `0x21a43a8`, which can enter the manager command gate
before posting to its mailbox. No reply receive or reverse manager-to-AKS
wait edge was found in that send action.

An **opt-in research candidate** changes only raw `0x2176d30` from
`MOV X1,#-1` (`0x92800001`) to `MOV X1,#0` (`0xd2800001`), bounding the
lazy service lookup while keeping stock client event-source registration
and gate locking. With X1=0, the kernel service wait takes the other branch
at raw `0x393a224`, computes a deadline from the current counter, and passes
it in X4 to deadline sleep raw `0x323c6f8` at raw `0x393a2c4`.
`KernelAKSResolver.endpointWaitPollRecord` requires the
complete clean 24C101 n104ap SHA-256, uniquely matches the executable
ADRP/ADD, matcher construction, null checks, and unlimited service-wait
sequence, then verifies that its ADRP/ADD resolves the unique
`"sep-endpoint,sks"` literal. The digest is an identity guard, not an
offset lookup. `kernel-boot-jit-aks-start-endpoint-poll-return-trap`
adds this one record to the calibrated stock-start A13 plan;
`kernel-boot-sep-endpoint-poll` adds it to the live-SEP plan. Neither plan
has been booted or staged into `.ios2731/Ramdisk`. A zero-timeout lookup
can return no endpoint, so even an A13 return would not establish SEPOS
communication. The focused host test passed with `xcrun swift test -c
release --filter
KernelLiveSEPResolverTests/test24C101SKSEndpointPollCandidateChangesOnlyTheWaitArgument`
(1 test, 0 failures). A production fix still requires proof that this is
the stock wait/owner path and that endpoint acquisition succeeds or retries
without losing required work. A1E supplies only process fields.

### Isolated endpoint-poll boot set, host verified only

The semantic resolver's focused release test passed again after replacing
its recorded offset with the unique instruction sequence and matching-string
xref: 1 test, 0 failures. The CLI applied
`boot-jit-aks-start-endpoint-poll-return-trap` to the clean 24C101 IM4P,
emitting 136 records. Independent replay of every bounded, nonoverlapping
record against the SHA-256-pinned clean raw kernel reproduced the entire
68,091,904-byte output (`999207a9bae4e99a081fde03105a86bb35565f04ab4ed57918e14a4f1ac98954`).
The stock `BLRAA X8,X16` and calibrated post-call A13 marker remain.
Compared with the previously stalled A13 raw kernel, only byte
`0x2176d33` differs, the high byte of `MOV X1,#-1` becoming `MOV X1,#0`.

The new ticket-bearing `Kernelcache.img4` is 68,101,832 bytes, SHA-256
`e829a30da2d8cd246be69bb5a0213fd5f6e2c87f2e8e9a1a70dac855c3b333f3`.
It differs from the stalled A13 IMG4 at only payload byte `0x2176d77`;
its extracted IM4M matches `.ios2731/apticket.im4m` byte for byte.
The separately composed 19-artifact research boot set is
`.ios2731/sep-research/Ramdisk.jit-aks-start-endpoint-poll-return-trap.research/`,
manifest SHA-256
`18e46f0f3630408d6fefda89379ec7a8e81459523584422176ae21d7c3371e16`.
All 19 artifacts match its manifest. Only `Kernelcache.img4` differs from
the stalled A13 set; the source set's manifest SHA-256 was
`a836206d94e7b6882dbf7c98bded313cf813c1a513f6e7ac5fcd34f878e45a06`.
Private replay and composition receipts are in
`.ios2731/sep-research/endpoint-poll-24C101-candidate/`.
The active `.ios2731/Ramdisk/` remains the verified `boot-jit --serial`
control, manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
No phone interaction, DFU transition, boot, restore, or provisioning was
part of this host preparation.

### Device test: endpoint poll returns from AKS start, but SKS remains absent

The operator put the same `iPhone12,1` / `n104ap` / CPID `0x8030` / board
`0x04` phone in usbliter8 pwnDFU. The host verified all 19 artifacts and
staged the isolated JIT/A13 poll set, preserving the known-good control.
`fw boot` finished its host commands with exit 0. The immutable Serialis
segment begins at capture byte `3170358` and is saved privately at
`.ios2731/sep-research/endpoint-poll-24C101-candidate/serialis-endpoint-poll-a13.snapshot-panic.raw`
(152,559 bytes, SHA-256
`90a1f492847e9cdefc95dfea7eb9265207d4ffe1b9ad6eb9018f3a8d7a08a763`).
It reports `SEP accepted IMG4` at segment line 1669, then the calibrated
`Break 0x0A13` panic at line 2552, with runtime PC
`0xfffffff037661964`. The marker is at the first instruction following
stock `BLRAA X8,X16`. This one-word perturbation therefore permits that
call to return in this boot, unlike the unmodified stock-start A13 run.
The marker is terminal, so it does not test later SEP behavior or prove the
identity of the contended lock owner. The host restored and reverified all
19 artifacts of the active control after upload.

A non-terminal `boot-sep-endpoint-poll` set was then generated from the same
clean raw kernel. Its 198 records independently replay to raw SHA-256
`c6fe5d7b540b482106a97ead9b50d68c4bc4296d2c69afdea2fbccc7cde9d8eb`.
Against the current 197-record `boot-sep-abi`/`boot-sep-port` baseline,
only byte `0x2176d33` differs. The earlier
`kernelcache.boot-sep.24C101.raw` predates the ABI port and is **not** the
baseline for this comparison. The new signed IMG4 has SHA-256
`96c688a2f601d40f65d5a9639de10e40e58e6d3a4bc2cf62edbef67287ac2222`
and differs from the earlier ordinary-DeviceTree SEP isolation IMG4 only
at payload byte `0x2176d77`; the embedded ticket matches the input ticket.
The 19-artifact research set is
`.ios2731/sep-research/Ramdisk.boot-sep-endpoint-poll.normal-dt.research/`,
manifest SHA-256
`b985872d04967c30238984721a2b2c7221c08ecc51bc03a3e40adc73c0ca4ddd`.
It retains the ordinary DeviceTree and `withSep: true`. All artifact hashes
match; only `Kernelcache.img4` differs from the prior SEP isolation set.

The operator returned the phone to pwnDFU for that set. `fw boot` again
completed host commands with exit 0. The immutable Serialis segment begins
at capture byte `3322917`, saved privately at
`.ios2731/sep-research/endpoint-poll-live-24C101-candidate/serialis-live-endpoint-poll.snapshot-panic.raw`
(208,389 bytes, SHA-256
`17879d2f4365e573e580775adf17f53083c3dda139e11e7cf10c7898f0a6f98d`).
It reaches `tzinit` (line 2594), `backboardd` (line 2812), and
`SpringBoard` (line 3022), past the previous early stall. It never
enumerated as the target in `idevice_id`; an initial unscoped lockdown
query reached a different connected iPhone and supplies no target evidence.
The segment records 82 `sep_endpoint() failed to initialize` and 81
`no sks endpoint to send to` lines, starting at lines 658 and 659 before
`SEP accepted IMG4` at line 1611 and recurring afterward. At line 3335,
selector 135 fails with `e00002d8`; line 3339 panics with
`"Failed to initialize SEP" @AppleKeyStore.cpp:3296`. This is direct
runtime evidence that polling permits boot progress while endpoint
acquisition fails. It does **not** show a SEPOS request/reply or prove that
an endpoint was ever published in this configuration. A zero-timeout poll
is therefore a research discriminator, not a usable SEP fix.

After another operator pwnDFU transition, the verified `boot-jit --serial`
control boot reached `backboardd` without panic. Target-scoped lockdown
returned `iPhone12,1`, iOS `27.3.1`, build `24C101`, and `Activated`.
Its private recovery segment has SHA-256
`ae0cc1abe873785bf9ea26a91d5b75a98036c2b8e041b7e56c04f15d70574fa4`.
The active `.ios2731/Ramdisk/` again holds the known-good control, with
all 19 artifact hashes verified and manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
No restore or provisioning ran in these tests.

### A20: direct owner action stack at the lazy SKS wait

The exact-24C101 research plan
`boot-jit-aks-start-endpoint-wait-entry-trap` keeps the stock client
`BLRAA`, the calibrated post-call A13, and the original unlimited SKS
lookup. It replaces only `MOV X1,#-1` at clean raw `0x2176d30` with
`BRK #0xA20` (`0xd4214400`), so the trap fires immediately before the
service-wait call. The resolver locates this instruction by the unique
executable sequence and `"sep-endpoint,sks"` reference under the complete
clean-kernel SHA-256 guard. Two focused release tests passed with zero
failures. All 136 bounded records independently replay to 68,091,904-byte
raw SHA-256
`6900e293a89f1cd0eaee2934f773b1bd8d07eaba06ea9ed187eb8db04c658d28`.
The signed IMG4 SHA-256 is
`70c9dcba350ce4c342c20b155c952c212de4a7ecc72422b44748c74d75f0b9d5`;
its ticket matches the input ticket. Against the stalled stock-start A13
IMG4, only the four payload bytes at `0x2176d74..0x2176d77` change. The
isolated 19-artifact set is
`.ios2731/sep-research/Ramdisk.jit-aks-start-endpoint-wait-entry-trap.research/`,
manifest SHA-256
`0f41bec2b0a5b1326a2b9ef6332d712e7e78281af80533e2647ccec013be2d43`.
The active host `.ios2731/Ramdisk/` was returned to the verified control
after upload and checked against its saved control copy.

The operator put the same phone into usbliter8 pwnDFU for this single
terminal boot. `fw boot` completed host commands with exit 0. The immutable
41,970-byte Serialis segment starts at capture byte `3800696` and is saved
at `.ios2731/sep-research/endpoint-wait-entry-24C101-candidate/serialis-A20.snapshot-panic.raw`,
SHA-256
`9e04895ee50c452662897b1bf87628dcbecc515aabadc45db08a97d31c787ac3`.
At segment line 660, `Break 0x0A20` fires as designed at runtime PC
`0xfffffff051316d30`, mapping through KernelCache slide `0x4819c000` to
clean raw `0x2176d30`. SEP IMG4 acceptance and post-call A13 had not
occurred. The panicked thread is tid 132 in PID 0 `kernel_task`.

The panic backtrace directly places this thread in the provider action:

| Clean raw return address | Call immediately before it | Meaning |
| --- | --- | --- |
| `0x2148d00` | `0x2148cfc` | Lazy accessor calls the SKS matching-service wait helper. |
| `0x2147ca4` | `0x2147ca0` | SKS send/reply calls the lazy endpoint accessor. |
| `0x39761ac` | `0x39761a8` | `IOCommandGate::runAction` invokes the provider action. |
| `0x21438ac` | `0x21438a8` | AKS wrapper calls `runAction` on provider+`0x180`. |
| `0x1f5f8fc`, `0x1f6f724` | Outer frames | These return addresses map into the AppleMobileFileIntegrity kext range printed by the same panic; their function names are unverified. |

The full mapped stack is in
`.ios2731/sep-research/endpoint-wait-entry-24C101-candidate/a20-device-observation.json`.
Kuna on the clean kernel confirms that wrapper's gate is
provider+`0x180`; its action `0x2147c4c` tails into send/reply
`0x2147c68`, which calls the accessor before either of its later
lock-releasing `commandSleep` sites. The accessor reads provider+`0x160`
and can call `0x2176ce8(provider, provider+0x160)`. The wait helper builds
the `"sep-endpoint,sks"` match and passes `-1` as its timeout. The
`runAction` implementation calls `closeGate` before invoking the action;
the service wait only releases its own recursive lock. **This proves the
provider-gate action reaches the entry instruction that would select the
unlimited SKS service wait on an untrapped boot.** Together with A19's
measured client-site gate contention and the A13 poll return, this is a
testable causal explanation for the initial start stall, not a direct
capture of both threads sleeping simultaneously. It does not capture the stock
client's exact sleeping PC, prove when the SKS endpoint would be published,
or establish a SEPOS reply. A1E would now add only the PID already observed
here and needs no device boot.

Host tracing of the endpoint publisher identifies a distinct, conditional
path: `AppleSEPDiscovery::_init` at unslid
`0xfffffff0091863f4` registers the message-`0xfd` callback
`0xfffffff00918645c`; its opcode-1 OOL advertisement branch calls
`0xfffffff009186800`, then `0xfffffff009185bd8` to create an endpoint nub.
The publisher at `0xfffffff009185c98` constructs the
`sep-endpoint,...` name, attaches the nub, and calls its registration
method. The virtual method labels are inferred from their use and slot
positions; the registration call chain is static instruction evidence.
`AppleSEPManager::start: control endpoints created` in serial precedes the
first missing-SKS error and does not assert that the SKS nub was advertised
or registered. No observed advertisement or SEPOS request/reply resolves
why SKS remains absent in the non-terminal poll boot.

### Control recovery after A20

After the operator returned the phone to usbliter8 pwnDFU, the already
restored `.ios2731/Ramdisk/` `boot-jit --serial` control was uploaded with
`fw boot --work-dir .ios2731 --board n104ap`; host commands exited 0.
Target-scoped lockdown returned `iPhone12,1`, iOS `27.3.1`, build `24C101`,
and `Activated`. The private 225,207-byte Serialis segment begins at capture
byte `3842666` and is saved at
`.ios2731/sep-research/endpoint-wait-entry-24C101-candidate/serialis-control-after-A20.snapshot-success.raw`,
SHA-256
`3c0f6ba91e2ceeb46218155816851831053055bbc7bd473a18c0a5d6d18b0264`.
It contains `backboardd` and `lockdownd` with no panic. All 19 active
control artifact hashes and its metadata matched the saved verified control
copy; the control manifest SHA-256 is
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
No erase, restore, or provisioning ran.

### Post-IMG4 host boundary

Kuna on the clean `AppleSEPManager` fileset resolves the bootstrap path at
unslid `0xfffffff0091a6b78`. It writes a `sep-booted` property, calls
`0xfffffff00919da24` to initiate bootstrap, then logs
`AppleSEPManager starting trace boot timer` and arms a 10,000-unit timer.
The non-terminal poll boot records `SEP accepted IMG4` followed by that
timer log, but no positive `AppleSEPDiscovery` OOL advertisement or SKS nub
registration. This establishes that the AP reached post-IMG4 bootstrap
initiation; it does **not** establish SEPOS readiness or explain why the
`sep-endpoint,sks` advertisement has not been observed. The publisher
path has no explicit AKS provider-gate acquisition in the decompiled slice,
so a gate dependency in another path remains an inference, not a verified
deadlock edge. Until endpoint publication is demonstrated, the guarded
zero-timeout poll cannot be promoted to a live-SEP fix.

### Discovery advertisement boundary and A21 direct probe: host verified

The `AppleSEPBooter` handler at unslid `0xfffffff00919ce44` treats boot
response opcode `0x6a` as `SEP accepted IMG4` and stores state `0x65` at
Booter+`0xb2`. That log is a boot-protocol acknowledgement, distinct from
the runtime `AppleSEPDiscovery` endpoint advertisement. The Booter path
logs `SEP booting` after sending the boot command at
`0xfffffff00919da24`. Neither line by itself proves SEPOS sent a runtime
message.

Kuna on the clean `AppleSEPManager` fileset shows `AppleSEPManager::start`
constructing discovery at `0xfffffff0091a4f68`. Discovery initialization
registers callback `0xfffffff00918645c` for message type `0xfd` at
`0xfffffff009186428..0xfffffff009186440`; its registration arguments are
X0=discovery object, X1=manager, X2=callback owner, X3=signed callback,
X4=0, W5=`0xfd`. The callback obtains its own attached workloop through
vtable+`0xc8`; the returned workloop's vtable+`0x98` checks whether
`TPIDR_EL1` owns that workloop gate. It then requires message byte 0 to be
`0xfd`. Opcode 0 records ID at byte 3 and the four-byte endpoint name at
bytes 4..7; opcode 1 matches the ID, records OOL sizes, and calls
`0xfffffff009186800` -> `0xfffffff009185bd8` -> publisher
`0xfffffff009185c98`. The publisher builds `sep-endpoint,<name>`, attaches
the nub, and calls `registerService` through vtable+`0x2a0` at
`0xfffffff009185d90` (resolved kernel target
`0xfffffff00a9392f8`). There is no explicit acquisition of the AKS
provider+`0x180` gate in this bounded callback-to-publisher slice.
An indirect IOKit registration dependency remains unproved.

The opt-in `boot-sep-endpoint-poll-discovery-name-trap` plan combines the
previous live-SEP diagnostic poll with a terminal `BRK #0xA21` at clean raw
`0x21824e0`, replacing `ADD X11,X19,#0xa9` only after the callback has
validated nonnull message, its gate, type `0xfd`, and opcode 0. At the
trap, W8 is the advertised endpoint ID and W9 its four-byte little-endian
name. The resolver requires the complete clean 24C101 n104ap SHA-256, a
unique executable decoder sequence, and exact ID/name-load preimages. The
focused release test passed with the clean raw fixture: 1 test, 0 failures.
All 199 records independently replay to raw SHA-256
`33926311db166c4eea42cb89654764aa41d9ef3b345d26126caa2dfe50a923ce`;
against the tested live poll, only raw `0x21824e0..0x21824e3` differs.

The corrected `rkrn` signed IMG4 SHA-256 is
`5852b77aaaa2bb4a2b9e1f9012b3bbd07edb427b943a61524f72221c2ce2692d`,
and only container bytes `0x2182524..0x2182527` differ from the prior
poll IMG4. Its embedded ticket matches the input byte for byte. A first
container made with the default `krnl` type failed the comparison and was
not staged. The isolated 19-artifact set is
`.ios2731/sep-research/Ramdisk.boot-sep-endpoint-poll-discovery-name-trap.normal-dt.research/`,
manifest SHA-256
`434d0d3c85b5a296743cf2a18765d444cb61835fb69520089bc59bb9fe305293`.
Only its kernel IMG4 differs from the prior device-tested poll set;
`withSep: true` and the ordinary DeviceTree remain. All hashes match.
The active `.ios2731/Ramdisk/` still holds the verified control, manifest
SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
No device action was part of this preparation. A21 would capture the
**first** valid name advertisement, which could be non-SKS; an absent A21
marker in one boot would only bound the observed path and interval.

### A21 device boot: no discovery advertisement before SEP panic

After the user put the same n104ap iPhone 11 into usbliter8 pwnDFU, the
19-artifact A21 set above was staged and rechecked. `fw boot` completed its
host-side upload and bootx commands with exit 0. The active host
`.ios2731/Ramdisk/` was then returned to the 19-artifact verified control,
manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
The terminal A21 set is preserved privately at
`.ios2731/sep-research/Ramdisk.A21.device-tested/`.

The immutable Serialis segment is
`.ios2731/sep-research/discovery-name-24C101-candidate/serialis-A21.snapshot-panic.raw`,
214,155 bytes, SHA-256
`2adae7ee50d95cffa329b816ff51e2ee45e2f39f8f89de0753885db712c3a915`.
It records `SEP accepted IMG4` at snapshot byte offset 96,966 and the manager
trace timer at 96,985. It has 107 `sep_endpoint() failed to initialize`
occurrences, 106 `no sks endpoint to send to` occurrences, and the
`Failed to initialize SEP` panic at snapshot byte offset 208,138
(`AppleKeyStore.cpp:3296`), with no `Break 0x0A21`. The latter is a bounded negative result:
no opcode-0 name advertisement reached the trap after the Discovery callback's
nonnull, own-workloop-gate, and type checks before the panic. It does not
prove that no other SEP mailbox message arrived or that no later
advertisement would have occurred.

Kuna tracing now shows the incoming route before Discovery. Manager start
registers mailbox callback `0xfffffff0091a5b44` via the processor's
vtable+`0x560`. That callback reads a mailbox word through vtable+`0x5a8`;
a nonzero return skips dispatch. When manager+`0xdc` equals 4, the callback
diverts all words to a Booter-associated hex logger using manager+`0xe8`
before selecting Discovery at
manager+`0xf0`. Otherwise a null Discovery pointer takes an error path;
its enqueue method can reject a full 32-slot ring, and its work method
returns without dequeuing if endpoint+`0x28` bit 0 is clear. These are
instruction-backed static alternatives, not observed causes of the A21
result. The live post-IMG4 mailbox sequence remains unobserved.

The `SEP accepted IMG4` line is a positive calibration for the receive
path. `AppleSEPBooter` registered callback `0xfffffff00919ce44` for byte-0
endpoint `0xff`; this callback checks opcode byte 2 and emits that line for
`0x6a`. The manager dispatcher sends the word to Booter+`0xe8` while
manager+`0xdc` is not 4; mode 4 instead calls a hex logger that cannot emit
the line. Thus the A21 boot received and processed at least that one normal
`0xff/0x6a` word. It does not prove that manager mode stayed non-4 or that
any `0xfd` word arrived later.

After the user's pwnDFU transition, the verified 19-artifact control boot
completed host-side upload and recovered target-scoped lockdown:
`iPhone12,1`, `27.3.1`, `24C101`, `Activated`. The immutable private recovery
segment at
`.ios2731/sep-research/discovery-name-24C101-candidate/serialis-control-after-A21.snapshot-success.raw`
is 252,373 bytes, SHA-256
`2c3bd6024adcd603ecafc8fef986d3ff93816783b5345b92927fe6318f0cb746`.
It contains `backboardd` and `lockdownd`, with no `panic(` or SEP panic.
The active control manifest remains SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`;
all 19 hashes were rechecked after recovery.

### A22/A23 mailbox routing probe: host verified, unbooted

The manager receive callback loads its routing state from manager+`0xdc` at
`0xfffffff0091a5c9c`. A state-4 word goes to a Booter-associated hex logger
before the endpoint-byte dispatch. In normal mode, `CMP W0,#0xfd` at
`0xfffffff0091a5cd0` branches to the Discovery pointer load at
`0xfffffff0091a5d28`; `0xff` words use the Booter endpoint. A normal-mode
`0xff` word with byte 2 `0xff` passes comparisons at
`0xfffffff0091a5cd8..0xfffffff0091a5cec` and stores state 4 at
`0xfffffff0091a5cf4`. The only direct constant-4 store found in the
bounded manager text is this instruction. These instruction paths explain
why a `0xff/0x6a` IMG4 acknowledgement can coexist with a later missing
Discovery advertisement, but do not show that the mode-4 path occurred.

The opt-in `boot-sep-endpoint-poll-mailbox-routing-traps` plan retains the
stock AKS start call and tested diagnostic poll. At raw `0x21a1cf0`, it
replaces `MOV W8,#4` with `LDR X0,[SP,#0x28]`; `BRK #0xA22` replaces the
following mode-4 store at raw `0x21a1cf4`. At raw `0x21a1d28`, the same
load replaces the Discovery pointer load; `BRK #0xA23` replaces the
following `CBNZ` at raw `0x21a1d2c`. The full 64-bit received word is in
X0 at either panic. Both traps terminate before the original state mutation
or enqueue. A22 means the `0xff/0xff` mode switch was about to occur; A23
means a raw `0xfd` word reached normal Discovery selection, without yet
proving the Discovery pointer, queue, workloop callback, or SKS publication.
The normal `0xff/0x6a` acknowledgement reaches neither site.

The focused exact-24C101 release test passed: one test, zero failures. It
checks all four preimages, both BRK words, the X0 loads, retained stock
AKS call, diagnostic poll, and mismatch refusal. All 202 records
independently replay to raw SHA-256
`d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d`;
only 14 bytes in the four routing words differ from the prior tested poll
raw image. The ticket-bearing `rkrn` IMG4 SHA-256 is
`d2ff09a06c977c4b1f2282b895888a8a1c849cdc606a2a7b3ba80d30314d28fd`;
its ticket matches the input and the same 14 bytes at container offset
`+0x44` are its only differences from the tested poll IMG4. The isolated
19-artifact set is
`.ios2731/sep-research/Ramdisk.boot-sep-endpoint-poll-mailbox-routing-traps.normal-dt.research/`,
manifest SHA-256
`0cc6c90eb3a7d27146baa66fa0570dfe8bd18b1ff555b853d298f759a5a95c1a`.
Only `Kernelcache.img4` differs from the device-tested poll set. The active
`.ios2731/Ramdisk/` remains the verified control; no device action was part
of this host preparation.

### A22/A23 device boot: no mailbox routing trap before SEP panic

After the user's pwnDFU transition, the exact 19-artifact routing-probe set
above was staged and rechecked. `fw boot` completed upload and bootx with
host exit 0. The active host `.ios2731/Ramdisk/` was returned to the verified
control immediately after upload; the diagnostic staged copy is preserved at
`.ios2731/sep-research/Ramdisk.A22-A23.device-tested/`. The immutable private
segment at
`.ios2731/sep-research/mailbox-routing-24C101-candidate/serialis-A22-A23.snapshot-panic.raw`
is 202,082 bytes, SHA-256
`06feb47319d14afc0be7b34b506c935a40523985e2fbf68a842d2c8c7c110567`.
Neither `Break 0x0A22` nor `Break 0x0A23` appears. It has one `SEP accepted
IMG4`, one manager trace timer, 89 `sep_endpoint() failed to initialize`,
88 `no sks endpoint to send to`, and one `Failed to initialize SEP` panic.

The boot records SEP status 1/2, accepted Tz0, `SEP booting`, and accepted
IMG4. It also reaches `backboardd` and `SpringBoard` before the AP panic,
consistent with the retained diagnostic endpoint poll allowing AKS start to
return. The IMG4 acknowledgement proves normal receive, `0xff/0x6a` routing, and
Booter callback for that message. No terminal hit means that neither the
targeted `0xff/0xff` state-4 store nor the normal `0xfd` Discovery selection
site executed before the AP panic in this boot. It does not show whether
SEPOS sent an advertisement that was lost before the manager callback,
whether the mailbox read later failed, or whether SEPOS never generated one.
It also does not establish a SEPOS request/reply or a usable SKS endpoint.

After the user's next pwnDFU transition, the verified control boot again
completed host upload. Target-scoped lockdown returned `iPhone12,1`,
`27.3.1`, `24C101`, `Activated`. The private recovery segment at
`.ios2731/sep-research/mailbox-routing-24C101-candidate/serialis-control-after-A22-A23.snapshot-success.raw`
is 241,256 bytes, SHA-256
`4040aa8dcebf549eaeb8cafc9514abc391e254cb9660fb5247dcfdb4293583fa`.
It contains `backboardd` and `lockdownd`, with no panic. The active control
manifest remains SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`;
all 19 artifacts were rechecked after recovery.

### Post-IMG4 readiness: host call path and current limit

The clean Booter callback at unslid `0xfffffff00919ce44` receives a queued
endpoint-`0xff` word. It extracts opcode byte 2 and compares it with `0x6a`
at `0xfffffff00919cefc` (raw `0x2198efc`). On that acknowledgement it clears
Booter+`0xa9` at `0xfffffff00919cf1c`, stores response `0x65` at
`0xfffffff00919d084`, and wakes the command gate. `bootSEP` waits on the
same flag through `0xfffffff00919d4dc`; its call at
`0xfffffff00919e2d0` returns success when the flag clears. Manager
bootstrap sets manager+`0xdc` to 5 at `0xfffffff0091a6de8` (raw
`0x21a2de8`), calls `bootSEP` at `0xfffffff0091a6e60`, and logs the trace
timer at `0xfffffff0091a6e78` **before** checking the return at
`0xfffffff0091a6ea4`. A nonzero return sets state 11 and logs bootstrap
failure. The observed IMG4 line plus absent failure log make a successful
AP `bootSEP` return likely; the timer line alone does not prove it.

A separate controller callback at unslid `0xfffffff00919b37c`, registered
at `0xfffffff00919b2fc..0xfffffff00919b320`, accepts endpoint byte 0,
tag byte 0, and opcode byte 2 `0x15` (`CMP` at `0xfffffff00919b4f4`). It
dispatches manager OS-active action `0xfffffff0091a8d9c` through the
manager command gate. In state 5 with manager+`0xc8` equal to 2, the action
can store state 7/8 at `0xfffffff0091a8ee4` (raw `0x21a4ee4`), log
`SEP/OS is alive`, and cancel the boot timer. The A22/A23 serial snapshot
contains no `SEP/OS is alive` line. This is a distinct positive readiness
milestone absent from the capture, but the normal manager mailbox route
accepts `0xfd` in any state other than 4. No instruction in that route makes
opcode `0x15` a proven prerequisite for a Discovery advertisement.

The active `KernelSEPSilenceResolver` replaces the manager boot-timeout
callback at raw `0x21a1a60/64` with `MOV X0,#0; RET`. The original callback,
registered at unslid `0xfffffff0091a50cc..0xfffffff0091a50e8`, returns
normally in state 7/8 but checks state 5/6 and reaches the
`SEP/OS failed to %s at stage %d` failure path. The stub can mask that
failure report and leaves the state unchanged; it cannot itself block a
normally delivered `0xfd` from the Discovery route. The separate
`notify-active` NOP at raw `0x21a4ffc` / unslid `0xfffffff0091a8ffc`
skips a failure branch after the OS-active state store, not the readiness
message path. Restoring failure reporting would be a diagnostic change,
not a demonstrated way to create an SKS endpoint.

The current runtime boundary is therefore post-IMG4, before an observed
SEPOS-alive notification or raw `0xfd` Discovery route. It is not yet
possible to choose a guarded production fix that preserves endpoint
acquisition and demonstrates native SEP. Avoid another device boot based
only on an absent log; first identify a specific boot/transport condition
or a direct failure artifact from the host path.

### XS fork comparison and the DeviceTree actually tested: host evidence

The sibling `../untethered-xs-liter8` fork targets A12 `d331pap`/`22H390`
for its reported live-SEP run, not this A13 `n104ap`/`24C101` kernel. Its
`--with-sep` source selects `boot-sep` and `devicetree-normal-sep`; that
DeviceTree plan omits `/product/boot-ios-diagnostics=1` while retaining
`no-effaceable-storage` and `ephemeral-storage`. The fork relates the omitted
property to later `DCBAASigner` BAA signing. Its README shows
`--fresh-ticket` in an example, but the option defaults off, the saved run
record does not state the executed command, and no raw XS `0xfd` or
`SEP/OS is alive` trace is preserved in the tracked run notes. Neither the
DeviceTree nor fresh-ticket explanation can be promoted to a proven cause
of this phone's missing advertisement by citing the fork.

There is a concrete discrepancy in *our tested artifact*. The A22/A23
receipt lists only `Kernelcache.img4` as changed, and its `DeviceTree.img4`
SHA-256 is identical to the active SEP-less control (`fac4066a75671c2a5b8295b3709f8dc3f32c01e1c047756c1629ce190aba4f50`).
The embedded A22/A23 IM4P is 235,018 bytes and contains
`boot-ios-diagnostics`; the clean-input `normal-sep` result is 234,978 bytes
and omits it. The latter was rebuilt with the release CLI from the exact
24C101 n104ap IPSW DeviceTree and byte-matches the earlier prepared
`DeviceTree.normal-sep.24C101.im4p`. Thus the `normal-dt` research labels
did **not** mean the XS-style `normal-sep` DeviceTree was device-tested.
The property is a real host-artifact mismatch, but its documented BAA effect
is downstream of the missing early SEP mailbox messages. iBoot also has a
conditional path at raw `0x23de0..0x23e0c` that can add the property when
its diagnostics flag getter at `0xe7d54` is set; that flag was not measured
in the boot.

The saved ticket and SEP payload have a tighter host check. The staged SEP
IM4P differs from the IPSW SEP IM4P only at bytes `0x0d..0x10`, the intended
`sepi` to `rsep` FourCC retype. The ticket's `sepi` digest matches the IPSW
IM4P, its `rsep` digest matches the staged IM4P, and its SEP nonce matches
the nonce logged during the successful restore. The staged SEP IMG4 embeds
that same ticket. No saved A22/A23 pwnDFU SEP nonce exists, so this does
**not** establish ticket freshness for the later boot. The XS fresh-ticket
path queries AP nonce, optional SEP nonce, and ECID before iBEC, but its
post-iBEC remint and pre-boot check compare only AP nonce; fresh signing
is optional there too.

Four archived `MODE: DFU`/`PWND: usbliter8` identity captures from the
initial Dec 27 device work (`pwndfu-query.raw`, `control-pwndfu-query.raw`,
`isolation-pwndfu-query.raw`, `recovery-control-pwndfu-query.raw` under
`.ios2731/sep-research/`) each contain a 20-byte `SNON` and an AP `NONC`.
The four SEP nonces are all distinct; **none matches the SEP nonce embedded
in the saved ticket**. The four AP nonces are also distinct; none matches
the ticket metadata's AP nonce. The first query was recorded before the
initial live-SEP upload in the Dec 27 run note, and its `SEP.img4` is
byte-identical to A22/A23's. The ticket was therefore stale relative to
that observed pwnDFU session. This is a concrete candidate for a SEP
firmware-start failure, not proof that SEP rejected the image: the Booter
still logged IMG4 acceptance, and A22/A23's own live nonce was not saved.
The raw identity values remain in ignored private files and are not
reproduced here.

For a bounded fresh-signing follow-up, the fork's TSS request builder was
run offline against this checkout's exact `BuildManifest.plist` and
`.ios2731/context.json`, using synthetic nonce and ECID values. It selected
one n104ap Erase identity and produced 53 component entries, including
`RestoreSEP`, with the `SepNonce` wire key. This validates host request
construction only: no TSS request was sent, no fresh ticket was obtained,
and no artifact was signed with a new ticket.

An isolated host-only A22/A23 set with the correctly rebuilt `normal-sep`
DeviceTree is at
`.ios2731/sep-research/Ramdisk.A22-A23.correct-normal-sep.unbooted/`.
Its manifest SHA-256 is
`964f6fba162bdcff2ca0604c1ee6dbd1e7ad688ffe13ff85694be11cd20fecff`.
The embedded IM4P and IM4M were extracted and compared byte-for-byte with
the rebuilt DeviceTree and saved ticket. All 19 manifest entries verify;
relative to the A22/A23 source set, only `DeviceTree.img4` and its manifest
change. Relative to the active control, only the kernel and DeviceTree
change. **No device boot used this corrected set.** It still embeds the
saved ticket; do not boot it if a live nonce differs. The live pwnDFU
comparison below found such a mismatch. A subsequent route trap can test
whether `0xfd` reaches normal Discovery routing after the remaining host
chain differences are addressed. These device actions require the operator's
exact direction.

### Fresh SEP ticket on the original A22/A23 route probe: device tested

The operator authorized one diagnostic boot after a read-only pwnDFU query
matched the expected ECID, CPID `0x8030`, and usbliter8 transport.
That query's AP and SEP nonces both differed from the saved restore ticket;
neither raw value was printed or saved in this note. A private, exact-build
research harness at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh_sep_ticket_probe.py`
kept the A22/A23 kernel and the previously tested DeviceTree. It uploaded
the existing iBSS/iBEC, queried both nonces after iBEC, and used the XS
fork's TSS request builder with the uniquely selected 24C101 n104ap Erase
identity. The new ticket was checked for matching ECID, AP nonce, SEP nonce,
`rsep` digest, and BuildManifest verification. **Only `SEP.img4` was
re-signed** in an isolated 19-artifact set; its IM4P and IM4M round-tripped
byte-for-byte. Both nonces remained stable immediately before `bootx`, and
the host boot command exited 0. The active `.ios2731/Ramdisk` control was
not replaced.

The immutable 229,922-byte Serialis segment is
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-ticket-A22-A23.serialis.snapshot-panic.raw`,
SHA-256
`a0cc14a862ae5e574ef9c3416ddf9849563b45f26101f321c0a864c78c37ec32`.
It contains one `SEP accepted IMG4`, zero `SEP/OS is alive`, zero
`Break 0x0A22`/`Break 0x0A23`, 121 endpoint-initialization failures,
120 `no sks endpoint to send to` errors, and one `Failed to initialize SEP`
panic. This directly shows that **a fresh nonce-bound ticket embedded in
SEP.img4 alone did not produce an observed normal `0xfd` route** in this
boot. It does not test a wholly fresh-signed boot chain, and it retains
the control DeviceTree with `boot-ios-diagnostics`; the corrected
`normal-sep` set above remains unbooted. The exact SEP-side failure and
whether either remaining difference matters are still unproved. The staging
directory retains its pre-run `.unbooted` name for provenance, although this
specific fresh-SEP-ticket set was device-tested.

The control segment captured after the fresh-ticket probe also contains one
`SEP booting`, one `SEP accepted IMG4`, and one AP trace-timer line, but no
`SEP/OS is alive`
line. It has the same two `(mapper-sep)` DART VM-space errors as both A22/A23
panic segments. Thus neither the Booter acknowledgement nor that DART error
distinguishes the failing live-SEP run from a successful SEP-less control.
The control does not exercise stock AKS endpoint operations, so its lack of
an alive line is not a direct measurement of a live SEPOS reply. The XS
fork's optional fresh-ticket workflow signs all unsent normal-boot IMG4
members; its post-iBEC remint and final check compare AP nonce only. Our
experiment checked both nonces but refreshed only SEP.img4. It therefore
cannot certify the fork's whole-chain result or attribute the absent `0xfd`
to any one of the remaining old-ticket IMG4 members.

A host-only digest audit extracted the A22/A23 IM4P from each uploaded IMG4
under the private `ticket-audit/` directory and used `ipsw img4 im4p info
--json` for the actual type rather than assuming a fixed DER header offset.
The saved and freshly minted IM4M both match the SHA-384 IM4P digest for
all twelve unmodified firmware members checked: ANE, AOP, AVE, GFX, ISP,
PMP, RestoreLogo, RestoreTrustCache, SEP (`rsep`), SIO, SPTM, and WCH. Both
tickets instead differ from the patched iBEC, DeviceTree, TXM, and kernelcache
digests. Those four are intentionally modified after the stock manifest
digest selection. The result rules out a wrong `rsep` payload digest in the
fresh ticket, but does not establish which image checks iBoot bypassed or
whether the SEP firmware completed its own startup.

For the next direct comparison, the corrected `normal-sep` A22/A23 set was
used as a host-only source. All 15 IMG4 members sent after iBEC were
extracted, then recreated with the saved ticket; **each recreated container
matched its source byte-for-byte**. The private
`full_chain_normal_sep_probe.py --preflight` checks the exact source manifest
SHA-256 above, all 19 artifact hashes, the corrected DeviceTree and SEP
IM4P hashes, all 15 old-ticket roundtrips, the twelve unmodified IM4P digests,
and the unique n104ap Erase identity. It passed, as did Python compilation.
Three host-only negative checks independently changed the expected source
manifest, DeviceTree IM4P, and SEP IM4P hashes in memory; each preflight
rejected the change without modifying the files.
At this host checkpoint the script's `--boot` path was unrun. The later
operator-directed run below loaded the existing iBSS/iBEC, minted after iBEC
for both live nonces, signed and round-tripped all 15 unsent IMG4 members,
checked both nonces before `bootx`, and ran A22/A23 with the corrected
DeviceTree. The already running iBEC retained its old ticket, as in a
post-iBEC XS remint; this probe does not reproduce every XS fresh-ticket
step. No phone action was taken in this host preflight.

After the operator returned the phone to pwnDFU, the unchanged active
`.ios2731/Ramdisk` manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`
and all 19 artifact hashes passed before and after the verified control
boot. `fw boot --work-dir .ios2731 --board n104ap --python .venv/bin/python3`
completed host upload and `bootx` with exit 0. Target-scoped lockdown,
selected by the saved ECID because two devices were connected, returned
`iPhone12,1`, `27.3.1`,
`24C101`, and `Activated`. The 250,204-byte private control serial segment
at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-ticket-control-after-panic.serialis.snapshot-success.raw`
has SHA-256
`760589af2720cc0a89cfd054dea524af43577e9fe1fc226715f70870ba5f4da7`
and no `panic(` marker. The normal boot and verified control are restored.

### Full post-iBEC fresh ticket plus normal-sep DeviceTree: iBoot rejected DT

The operator directed one boot of the host-verified probe above on the same
24C101 n104ap phone. The script verified the exact-build input, uploaded
the existing iBSS and old-ticket iBEC, read both live nonces after iBEC,
obtained a TSS ticket checked for ECID, both nonces and the `rsep` digest,
and re-signed all 15 unsent IMG4 containers. Each new container round-tripped
its original IM4P and the new IM4M. All 19 isolated artifact hashes passed,
and the AP and SEP nonces remained stable immediately before `bootx`. The
host command exited 0; that status reports transport completion only.

The immutable 6,994-byte serial segment is
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/full-chain-normal-sep.serialis.snapshot-iboot-dt-rejected.raw`,
SHA-256
`4933c17580c4c44976ec8c579ca6cb8fd44d08587d597ec6191ae45b95b6c7c1`.
iBEC printed **`Device Tree image not valid` once** at decoded line 251,
then remained at its recovery prompt. There was no kernel output, A22/A23
trap, `SEP accepted IMG4`, or SEP panic. The 19-artifact isolated set has
manifest SHA-256
`89365b70460fa40664e1c296d9e8b6d5a1f6edf4dc56abe67f444dbfb11757bd`.
This boot therefore cannot answer whether a wholly fresh-signed later chain
would restore the missing `0xfd` message; it failed earlier at iBEC's DT
acceptance boundary. The old-ticket corrected DT set itself remains unbooted.

Host tracing of the exact 24C101 patched iBEC raw image found the sole
`Device Tree image not valid` string at raw `0x13af01`, loaded by the
ADRP/ADD at `0xa6244/0xa6248`. The DT loader places type `rdtr` at
`0xa6130..0xa6138`, calls the image-validation wrapper at `0xa61a4` ->
`0x699cc`, and branches to that error string when W0 is nonzero at
`0xa61a8`. Kuna further traces `0x699cc` -> `0x6983c`: it first calls
`0x68f2c` to obtain an IMG4 object, then (when nonnull) calls `0x68b70`
and returns `-1` for either a null object or a negative evaluation result.
The serial does not expose which one occurred. The later call at `0xa61c4`
that consumes the validated image was not reached on the error branch.
The patched iBEC and the companion iBoot
raw image have identical bytes across `0xa6040..0xa6260`; the iBEC's
69 changed bytes lie elsewhere. This supports an IMG4 parse/evaluation
failure before DeviceTree properties are processed. **The specific failed check is
unproved.** The newly signed DT differs from the earlier booted DT in both
its IM4P (the `normal-sep` property composition) and its IM4M (live nonces);
the old-ticket iBEC is a third relevant condition. No single cause can be
assigned from this combined run. The saved and fresh tickets have the same
image-digest entries; their IM4M differences are AP nonce, SEP nonce,
`srvn`, and signature.
The XS fork's `scripts/device_boot.py` signs iBEC before sending it
(`sign_normal_set` in the fresh normal path), then remints the unsent members
if AP nonce changes after iBEC. This probe minted only after the existing
iBEC had already started, so it does not test that XS pre-iBEC ticket step.

After the operator returned the phone to pwnDFU, the unchanged active
`.ios2731/Ramdisk` control manifest and all 19 artifacts passed hash
verification before and after `fw boot`. Host upload/`bootx` exited 0;
target-scoped lockdown returned `iPhone12,1`, `27.3.1`, `24C101`, and
`Activated`. The private 242,841-byte control serial segment at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/full-chain-control.serialis.snapshot-success.raw`
has SHA-256
`c36b480ae802dc6055545a68458520f3447d26fe9c0d329dfbee6908367a7dda`,
one `lockdownd`, and no `panic(` or DT rejection. The phone is back on the
verified normal control boot. No erase, restore, or provisioning ran.

### Host-only XS pre-iBEC signing follow-up: prepared, not booted

The XS fork's `scripts/device_boot.py` `sign_normal_set` signs iBEC while
iBSS recovery is active, then uploads iBEC. After iBEC re-enumerates, its
`remint_normal_set` signs the remaining members if the AP nonce changed.
Our earlier full-chain probe retained old-ticket iBEC; its DT rejection
therefore did not exercise this XS step. The private
`pre_ibec_fresh_original_dt_probe.py` under
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/` prepares the direct
follow-up with the original A22/A23 DeviceTree, whose earlier boot reached
the kernel. It checks **both** AP and SEP nonces after iBEC and re-mints the
15 unsent members if either changed. It leaves `.ios2731/Ramdisk` untouched.

The source manifest SHA-256 is
`0cc6c90eb3a7d27146baa66fa0570dfe8bd18b1ff555b853d298f759a5a95c1a`.
The original iBEC and DeviceTree IM4Ps have SHA-256
`e2d937d0bdfb03c8bd6d50b67865ed0b546be861bfdede038426c7d1079da4d4`
and `b0ad385d0110666434a20d38d706a38bdc8e553bed1a93589d2eb3e53a292662`.
All 16 IMG4 members round-tripped byte-for-byte with the saved ticket.
The guarded `--preflight` passed the exact source, all 19 artifact hashes,
both IM4Ps, unique n104ap Erase identity, 12 unmodified member digests,
and unchanged verified control. Four injected wrong-hash negatives were
rejected. Python compilation passed. An isolated offline `sign_members`
smoke test signed and extracted all 16 with the saved ticket; every output
was byte-identical to the source and its manifest hash remained the source
hash above. The installed Liter8 CLI has no XS `img4 assert-nonce` command;
this probe instead checks the fresh IM4M's ECID and both nonce fields, then
round-trips each new IMG4 to verify that it embeds that exact IM4M.

Focused Kuna on the exact patched iBEC's `0x68b70` evaluation routine found
that it dispatches into a larger IMG4 payload evaluator at `0x20bd0` after
object and tag checks. This narrows the rejected DT to the IMG4 evaluation
path, but the serial does not expose its return code or failed subcheck.
The full evaluator decompilation is retained privately in
`iboot-dt-rejection/ibec-img4-payload-evaluate.kuna.txt`; no failed digest,
nonce, signature, or DT property check has been individually proved.

No phone action was taken during that host preflight. The operator later
directed the exact diagnostic boot and recovery, recorded next.

### Pre-iBEC fresh-ticket boot: new ticket-hash Preboot path lacks SEP file

On the same 24C101 n104ap phone, the guarded probe used the original A22/A23
DeviceTree, uploaded iBSS, acquired both nonces in iBSS recovery, minted an
Apple TSS ticket checked against ECID, both nonces and `rsep`, and signed
and round-tripped all 16 IMG4 members including iBEC before uploading it.
Both AP and SEP nonces were unchanged after iBEC and immediately before
`bootx`; all 19 isolated artifact hashes passed. The candidate manifest
SHA-256 is
`7997080c2d444cc99fcd8e7bb07442ed52b07fc89f0c7697b04e99d11112b763`.
Host transport exited 0, which is not a device success claim.

The immutable 97,315-byte serial segment at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/pre-ibec-fresh-original-dt.serialis.snapshot-seputil-panic.raw`
has SHA-256
`da626fa306c5505bbbabe9b6a7eb47274175b182ad4ea375178490e057cbcc67`.
It reached the kernel, mounted Preboot, and logged the same visible boot
arguments as the earlier SEP-only fresh-ticket boot. It did not print
`Device Tree image not valid`, `SEP accepted IMG4`, `SEP/OS is alive`, or
hit A22/A23. Instead, `init_data_protection` failed to open
`/private/preboot/<ticket-hash>/usr/standalone/firmware/sep-firmware.img4`
with ENOENT; `seputil[6]` exited with status 5 and triggered one panic.
The 96-hex directory in that exact serial path equals **SHA-384 of the
fresh pre-iBEC IM4M byte-for-byte**. It does not equal SHA-384 of the saved
restore IM4M. Conversely, the prior SEP-only fresh-ticket and successful
control serials both reference the saved IM4M's SHA-384 Preboot directory
six times each, and never the new hash. The fresh-ticket path is therefore
the concrete cause of this `seputil` ENOENT; the specific device-side
selection instruction was not traced. The XS fork's `--fresh-ticket`
`device_boot.py` signs the chain but contains no matching Preboot directory
provisioning step. Its 22H390 `--with-sep` report does not establish that
the optional fresh-ticket path survived this Preboot handoff on A13.
The original DeviceTree's `/chosen/boot-manifest-hash` field is a 48-byte
zero placeholder in the IM4P, consistent with a boot-time ticket hash being
installed later. No DT-property override is assumed from that observation.
The provisioned Preboot `sep-firmware.img4` copy at
`.ios2731/device-runtime/workflow/dev_sep.img4` is a `sepi` IM4P, not the
uploaded `rsep` IM4P. It matches its own extracted ticket's `sepi` digest,
but differs from the exact 24C101 IPSW `sepi` IM4P and does **not** match
the new ticket's `sepi` digest. The IPSW `sepi` and boot-upload `rsep` IM4Ps
have the same length and differ only in the four type bytes at offsets
`13..16`; the encrypted firmware payload is byte-identical. This means
blindly copying the old Preboot IMG4 or the uploaded `rsep` into the new
hash directory would not be a verified fix. Why the provisioned on-disk
`sepi` differs from this exact IPSW source remains open; the archived
provisioning flow did find exactly one Preboot SEP image at that time.
An isolated host-built `sepi` IMG4 now lives at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/preboot-sepi-correction-24C101/sep-firmware.img4`,
SHA-256
`59a66649d8f1d5041f78600dcbdd0d82b7bbf03d4762457f5c34ff0609a82dd7`.
It uses the exact 24C101 IPSW `sepi` IM4P and saved restore IM4M. The
IM4P's SHA-384 matches that ticket's `sepi` digest; the IM4M passed
BuildManifest verification; both embedded components round-tripped
byte-for-byte. This is a **host candidate only**. The provisioned on-disk
`sepi` is internally consistent with its *own different* IM4M, so the
payload mismatch alone does not prove an invalid on-device image or the
cause of the missing `0xfd` message. Its current device-side hash and the
seputil-to-Booter image path were unverified at this host checkpoint. The
read-only device check below resolves the current file hash.
The archived Preboot IM4M has the same ECID, chip and board as the saved
24C101 restore ticket, but different AP/SEP nonces and different `sepi` and
`rsep` digests. It fails verification against the exact 24C101
BuildManifest, while the saved restore IM4M passes. The provisioning script
found exactly one `sep-firmware.img4` anywhere under mounted Preboot and
copied it; it did **not** record the source subdirectory. Therefore this
archived file cannot yet be assigned to the saved ticket-hash directory or
treated as the current file from this archived copy alone.

This boot cannot answer the earlier missing normal `0xfd` message: that
earlier SEP-only fresh-ticket run reached `SEP accepted IMG4` and later
panicked on missing SKS, whereas the fully fresh-signed run stopped before
that milestone. The pre-iBEC ticket and original DT also changed together
relative to the corrected-DT/old-iBEC rejection, so neither change alone
is proved to have cleared it.

After the operator returned the phone to pwnDFU, the unchanged active
`.ios2731/Ramdisk` control manifest and all 19 members passed hash checks
before and after `fw boot`. Host upload and `bootx` exited 0; target-scoped
lockdown returned `iPhone12,1`, `27.3.1`, `24C101`, `Activated`. The private
241,486-byte recovery serial at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/pre-ibec-fresh-original-dt-control.serialis.snapshot-success.raw`
has SHA-256
`a4ded33dd66c8aa3c30a60bc9eee7ced2a9643bca053a45730a4bb79cbfd5edd`,
one `lockdownd`, and no `panic(` or DT rejection. No erase, restore,
provisioning, or Preboot write ran.

### Read-only Preboot lineage check: saved path is already exact 24C101

With the operator's separate authorization, a target-scoped SSH connection
selected the normally booted 24C101 n104ap phone by its saved ECID and
checked only the saved and fresh ticket-hash firmware paths. The private
boolean/hash observation is
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/preboot-readonly-check.json`.
The saved-ticket SHA-384 directory exists, and its
`usr/standalone/firmware/sep-firmware.img4` is 6,990,509 bytes. Its SHA-256
**equals** the host-built exact 24C101 `sepi` IMG4 above,
`59a66649d8f1d5041f78600dcbdd0d82b7bbf03d4762457f5c34ff0609a82dd7`.
It does **not** equal the archived `dev_sep.img4` copied by the earlier
provisioning run. The fresh-ticket SHA-384 firmware directory and its SEP
file are absent. No remote file was changed.

The archived `sepi` mismatch is not a current saved-path defect: that path
contains the exact IPSW `sepi` plus the saved ticket. No archived readback
proves its bytes at the time of the earlier A22/A23 boot, so this does not
settle that boot's missing `0xfd`. It confirms the
fresh-chain `seputil` ENOENT at the directory level. The reason for the
earlier missing mailbox advertisement remains upstream of the observed
Discovery route; no new SEP boot is justified by this inventory alone.
Host parsing of both A22/A23 DeviceTree IM4Ps with `ipsw dtree --json`
found exactly one structural difference: `normal-sep` removes
`/product/boot-ios-diagnostics`. The clean 24C101 kernelcache has no
literal `boot-ios-diagnostics` string, while its early SEP paths do refer
to `sepfw-load-at-boot` and `boot-manifest-hash`. This does not exclude a
userland or indirect property reader, but supplies no positive mechanism
by which the corrected DT alone would generate the absent early mailbox
`0xfd`. Keep that old-ticket DT set unbooted unless a direct reason to test
this property emerges.

### Post-IMG4 runtime-message boundary: additional host trace

Clean-kernel instruction windows and the exact A22/A23 kernel comparison are
saved under `.ios2731/sep-research/sep-live-boundary-24C101/`. The tested
kernel leaves the EP0 controller at unslid
`0xfffffff00919b22c..19b700` byte-identical to stock. Its manager receive
callback `0xfffffff0091a5b44..1a5e50` differs only at the A22/A23 trap
sites. The OS-active function differs only at the later `notify-active` NOP
(`0xfffffff0091a8ffc`), after its readiness-state store and alive log.

The manager receive callback reads words through processor vtable+`0x5a8`
(`0xfffffff0091a5bd0..1a5bf0`); a zero return means a word was read. The
special EP0 `0x15`/`0x0f` wake flag at manager+`0x1a1` starts as 1 because
the constructor stores `0x01ff` at manager+`0x1a0`
(`0xfffffff0091a46b0..1a46b4`). It is cleared in a separate state-9
handshake (`0xfffffff0091a89c4`). Therefore the first normal-boot `0x15`
would pass to the EP0 controller, rather than being consumed by this early
wake case. The EP0 controller's `0x15` branch at
`0xfffffff00919b4f4..19b4f8` reaches the manager OS-active action via
`0xfffffff0091aa348..1aa3cc`. The observed `power state 0 -> 2` corresponds
to storing manager+`0xc8`=2 at `0xfffffff0091a9e80`; bootstrap stores
manager+`0xdc`=5 at `0xfffffff0091a6de8`. In that state/power combination,
the OS-active action stores state 8 and logs `SEP/OS is alive`
(`0xfffffff0091a8ee4..1a8f00`). The values are instruction/serial
inferences, not direct field readbacks at message time. No such log appears
in the A22/A23 or fresh-SEP-ticket captures.

A raw `0xfd` word in normal manager mode would reach the A23 trap before
the Discovery pointer null check or enqueue. The inspected manager route's
literal transition to mode 4 is the `0xff/0xff` store at
`0xfffffff0091a5cf4`, replaced by A22; neither trap fired. Thus there is
no observed AP dispatch branch explaining both absent runtime messages.
The Booter `0xff/0x6a` IMG4 ACK proves the receive path handled a boot
word, and its ACK/shmbuf-wait path has no local receive-callback teardown.
It does not prove continuous post-ACK transport. The A22/A23 panic calendar
is 07:21:46 UTC, about 12 seconds after the IMG4 ACK near the 07:21:34
launchd line; the trace boot timer finished before panic.

The observed `AppleSEPFirmware::_copyInData` comes from the descriptor-fed
`AppleSEPManager::setFirmwareBytes` path at `0xfffffff0091a6930` through
constructor `0xfffffff009193148`, not solely the `sepfw-loaded` preload
path. The earlier `SEP status: 1/2` lines are Booter mailbox replies:
the callback loads the incoming word from X2 at `0xfffffff00919ce5c`,
extracts opcode byte 2 at `0xfffffff00919ce84`, then stores/logs the
status payload at `0xfffffff00919cff4..19d010`. They are not an
independent post-ACK hardware-status read. The active power-notification
entry stub is also not the early cause:
the stock callback passes a zero count to `0xfffffff0091ad080`, whose
zero-count path returns immediately, and both return zero. The XS fork's
`normal-sep` omission of `boot-ios-diagnostics` is documented there for a
later BAA signing effect; no host instruction yet ties it to early `0x15`
or `0xfd`.

**Bounded conclusion:** no runtime SEPOS message was observed at the AP
manager before panic. The strongest inference is that no EP0 `0x15` was
delivered in the expected boot state; A22/A23 directly exclude their
targeted `0xff/0xff` and normally routed `0xfd` sites. Whether SEPOS failed
to execute or post-ACK mailbox transport stopped remains unproved. A useful
next device test must capture post-ACK raw processor receive results/words
and manager state/power together, plus an independent SEP-side execution
signal to distinguish SEPOS failure from transport failure. No phone
operation was performed for this host trace.

### Exact 24C101 boot-time `sepi` load path

Host disassembly of the exact 24C101 `seputil` and clean kernel closes the
runtime-firmware provenance gap. Launchd's `data-protection` task invokes
`/usr/libexec/init_data_protection`, a symlink to `seputil` (SHA-256
`c48486343ab1cce24a46aff081b7da97b9f180ff16d275210d840bd1543c15ee`).
Its `init_data_protection` branch at `0x100001d58..1d6c` tests
`/chosen/sepfw-load-at-boot` at `0x100002fe4..2ff0`. This property was 1
in the A22/A23 serial. It calls `lookupPathForPersonalizedData(5)` at
`0x100003314..320`, reads that path at `0x100003340..358` through
`0x100008634` (`open`/`fstat`/`read`), and passes the file buffer to
`IOConnectCallMethod` selector 6 with four scalar inputs at
`0x100003774..7a4` and `0x100008a70..aa0`.

The clean kernel's `AppleSEPUserClient` dispatch table has 24-byte entries
from raw `0xeee888`. Entry 6 at `0xeee918` targets unslid
`0xfffffff00919486c` (`DispatchUserClientLoadFirmware`), with four scalar
inputs and a variable structure. That method requires the structure input
descriptor and calls `AppleSEPManager::setFirmwareBytes` at
`0xfffffff009194884..48a0`. The manager constructs firmware from that
descriptor at `0xfffffff0091a6a10..a34`, then bootstraps. This directly
connects the Preboot file to the observed `_copyInData` and Booter messages.
The full instruction and ABI trace is in the private
`sep-live-boundary-24C101/README.md`.

The fresh `SEP.img4` experiment changed only uploaded `rsep`, not this
Preboot `sepi` input. Its fresh ticket and stable post-iBEC nonces therefore
do **not** rule out a stale runtime `sepi` ticket as the missing-message
cause. The full fresh-chain experiment selected a new ticket-hash Preboot
directory without `sep-firmware.img4`, so `seputil` exited before the Booter
boundary. The saved path currently contains an exact 24C101 `sepi` signed
with the saved ticket, but its bytes during A22/A23 were not read back and
that boot's SEP nonce was not recorded. A stale runtime ticket is a
**candidate**, not a proved SEP rejection. The next useful boot must
provide a current-nonce `sepi` in the fresh ticket's selected Preboot path
*during the same boot* or capture a direct SEP rejection/PC trace. Merely
repeating fresh `rsep`, A22/A23, or the missing-file full chain does not
answer why `0xfd` is absent.

The exact iBoot raw image has a separate `sepi` preload state: the
`rsepfirmware` handler evaluates `rsep` at `0xcb39c..b53c`, while the
`sepi` setup calls `0xca2cc` with type `sepi` and populates the preload
global at `0xca49c..4a8`. The kernel tests `sepfw-loaded` before constructing
a preloaded firmware object at `0xfffffff0091a536c..398`. The tested
`_copyInData` path came from `seputil` instead. Host evidence does not show
that the uploaded `rsep` is a valid preload buffer; setting
`sepfw-loaded=1` by itself is not a justified device test.

### Direct generic `firmware` upload of fresh `sepi`: no preload

The operator authorized one direct diagnostic boot on the same 24C101
`n104ap` phone and supplied usbliter8 pwnDFU. The isolated
`fresh_sepi_generic_probe.py` passed exact-build host preflight, minted a
ticket in iBSS that bound the live ECID, AP nonce and SEP nonce, signed and
round-tripped all 16 chain members including iBEC and the exact IPSW `sepi`,
and observed unchanged nonces after iBEC. It uploaded the `sepi` IMG4 with
iBoot's generic `firmware` command before the ordinary DeviceTree, `rsep`,
kernel and `bootx` sequence. Host upload and `bootx` exited 0.

The immutable 96,795-byte serial segment at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-generic.serialis.snapshot-seputil-panic.raw`
has SHA-256
`ed4f58b7a312614febf9fe7ac2eebca49a1c9c488575d3cbf8ee295b1d3f0d80`.
At logical line 1521, `init_data_protection` reported ENOENT for
`sep-firmware.img4` under a directory that exactly equals SHA-384 of this
boot's fresh IM4M. At line 1525, `seputil[6]` exited with status 5 and
triggered panic. There is no `SEP accepted IMG4`, `SEP/OS is alive`, or A23
hit before that panic. This directly disproves generic upload *alone* as a
usable `sepi` preload for this boot; it does not establish what happened
after IMG4 acceptance in the earlier saved-path runs.

After the operator's next pwnDFU transition, the unchanged verified
`.ios2731/Ramdisk` manifest and all 19 members passed hashes. The
235,980-byte control serial snapshot at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-generic-control.serialis.snapshot-success.raw`
has SHA-256
`f9b83d1d0baf4db145e135d4acd5be0ee38fa5a6591f9c3f03a849d7be24dc59`.
It reached early boot completion, `backboardd`, and `lockdownd` with no
`panic(`. No erase or Preboot write ran.

Host disassembly initially suggested a narrower preload candidate. Exact iBEC raw
`0x5608..5620` registers `sepfw-path` with default
`/usr/standalone/firmware/sep-firmware.img4`; the boot path reads that key
at `0x1900..1920` and invokes the `sepi` setup at `0x1a50` if no preload
exists. The image also references `/boot/iboot_firmware` at `0x6174`.
The private `fresh_sepi_ibec_path_probe.py` changes only the default-value
pointer instruction at `0x5614` and end-pointer instruction at `0x561c` in
an isolated iBEC IM4P. The changed IM4P differs in only those two
instructions and an old-ticket host IMG4 roundtrip passed. Independent
call-graph review then **invalidated this route before device boot**:
`sepfw-path` is read only by the on-disk boot function at raw `0x1838`.
Recovery `bootx` enters at `0x5dd8`, handles `/boot/iboot_firmware` at
`0x6174`, `/boot/sep-firmware` at `0x61a4` and `/boot/kernelcache` at
`0x6264`, and has no direct call to `sub_caed8`/`sub_cac70` or the
`sub_ca2cc` preload writer. The private candidate's `--boot` action is
disabled. Its IMG4 roundtrip is a host artifact, not a usable SEP fix.

The next isolated host candidate targets the recovery path actually used by
`bootx`. At raw `0x61a4..61bc`, recovery iBEC prepares the four path
arguments for `/boot/sep-firmware` and calls `sub_cb21c`. The
`fresh_sepi_rsep_preload_probe.py` candidate changes only the BL at raw
`0x61bc`, from `18 14 03 94` (`sub_cb21c`) to `ad 12 03 94`
(`sub_cac70`). The unchanged caller ABI supplies the path quartet and tests
the return at `0x61c4`. `sub_cac70` calls `sub_ca2cc` with `sepi`; on
success, that helper writes the globals tested by `sub_c9e10` and used
to publish `sepfw-loaded` at `0x2ae64..2ae98`.

The stock `rsepfirmware` upload path's W4=`rsep` value at `0xcb46c..470`
is an allowlist input to `sub_ca4c0`, which admits `rsep`, `sepi`, and
`stg1` at `0xca4e4..508`; X4 is overwritten before its later range check.
The later `sub_ca624` receives a parsed-object pointer, not that FourCC.
Thus the checked instruction path has no proven `sepi` type rejection.
The script uses the exact 24C101 `sepi` IM4P and asserts its SHA-384 matches
the fresh ticket's `sepi` DGST. It captures the `rsepfirmware` host command
output privately and refuses `bootx` on a nonzero exit or explicit error.
Exact iBEC input hashes, the one-instruction delta, host IMG4 roundtrip,
19-member control hashes, Python syntax, and `git diff --check` passed.
**At this host checkpoint the route had not yet been device-booted.**

### One-BL recovery `sepi` preload attempt: file load remained active

The operator supplied the same phone in usbliter8 pwnDFU and directed one
diagnostic boot of the guarded candidate above. The exact-build host
preflight passed. In iBSS, the script requested a fresh ticket for the
observed ECID and both AP/SEP nonces; 16 chain IMG4 members and the exact
24C101 `sepi` were signed and round-tripped. The iBEC IM4P changed only
the one BL at raw `0x61bc`. AP and SEP nonces stayed stable after iBEC.
The script uploaded `sepi` through `rsepfirmware`, whose host command
returned 0 with empty stdout and stderr, then uploaded the kernel and sent
`bootx`; host upload/boot commands exited 0. Empty command output is not a
device-side acceptance acknowledgement.

The immutable 97,833-byte Serialis segment at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-rsep-preload.serialis.snapshot-seputil-panic.raw`
has SHA-256
`4ff41d72d3ba32ab0dc3604ffcc99590798500c0065d9a1de91b50dfe98b6ef1`.
At logical line 1597, `init_data_protection` reported ENOENT for the
fresh-ticket SHA-384 Preboot directory's `sep-firmware.img4`; at line 1601,
`seputil[6]` exited with status 5 and triggered a panic. There was no
`SEP accepted IMG4`, `SEP/OS is alive`, or A23 marker. Exact 24C101
`seputil` instructions set W21 from the `sepfw-loaded` property at
`0x100002b28..2b38`, then `TBNZ W21,#0` at `0x100003310` skips the
Preboot lookup. Since the lookup ran, the property was absent or zero
in this boot. The device evidence does not yet say whether the modified
iBEC call failed to populate preload state, or populated it without a
kernel-visible property. The one-BL change is **not a SEP fix**.

After the operator returned the phone to pwnDFU, the verified
`.ios2731/Ramdisk` control manifest and all 19 members passed hashes.
The 217,573-byte recovery serial at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-rsep-preload-control.serialis.snapshot-success.raw`
has SHA-256
`212f48ed34759e7a9c37934958f39ba832daedc350e62d1007950641c46c727c`.
It reached early boot completion, `backboardd`, and `lockdownd` with no
`panic(`. No erase or Preboot write ran.

The host review corrected two hypotheses before this boot. First,
redirecting the on-disk `sepfw-path` default was rejected because recovery
`bootx` never reads that property. Second, an intermediate reading of
`sub_ca4c0` mistakenly called the `rsep` W4 argument an expected IMG4
type. Instruction-level tracing showed it is an allowlist input and is
overwritten before the later range check. The corrected statement is only
that the checked path contains no proven `sepi` type rejection; runtime
acceptance was not established by the empty command response. These
corrections are retained to avoid repeating either false lead.

The subsequent exact-iBEC call-path review narrows the latest failure.
Recovery `bootx` tests W0 from the patched BL at `0x61c4`; nonzero goes
through `0x634c` and `0x6378` to the error/retry path at `0x6004`, rather
than advancing to DeviceTree and kernel. `sub_cac70` calls the `sepi`
loader `sub_ca2cc` at `0xcadac..0xcadc8` and returns success only if that
loader succeeds. On success, `sub_ca2cc` writes preload globals at
`0x2878d0..0x2878f0` (`0xca49c..0xca4a8`). An earlier reading here
**incorrectly** identified the last global as the nonzero constant
`0x2000000`. `sub_e5370` supplies that value as an allocation ceiling,
but `0xca3c8` overwrites X20 with the selected `[X25]` payload length
plus an optional `0x18` header, and `0xca4a8` stores that computed size
at `0x2878f0`. The success path has an upper-bound check but no explicit
nonzero-size check. A zero-size selection can therefore return zero while
`sub_c9e10` still fails its two-global nonzero check. Whether the uploaded
`sepi` actually produces that zero-size selection remains unproved.
The staged iBEC IM4P contains
the intended patched BL bytes `ad 12 03 94` at raw `0x61bc`. Later,
`bootx` calls `sub_f58` at `0x62e4`; its DeviceTree path reaches
`sub_2adb8`, which consults those
globals through `sub_c9e10` and builds `sepfw-loaded` at
`0x2ae64..2aeb4`. **Inference:** if the modified iBEC was the executing
image, reaching the kernel means the patched loader returned zero. The
remaining gap may be the selected payload size, a skipped publisher, or
the handoff to the kernel property read by
`seputil`, not a demonstrated `rsep` type gate. The current serial does not
show W0, the globals, the exported DeviceTree, or the executing iBEC bytes.

### Decision ledger after the two fresh-`sepi` boots

| Idea or claim | Evidence and correction | Status |
| --- | --- | --- |
| A fresh ticket for uploaded `rsep` would restore Discovery | The SEP-only fresh-ticket A22/A23 boot still reached Booter acceptance without A22/A23 or SEPOS-alive, then lacked SKS. It did not refresh boot-time `sepi`. | Disproved as a sufficient fix; original missing `0xfd` unresolved. |
| A fully fresh chain would test that same late failure | With the original DeviceTree and pre-iBEC signing, it reached `seputil` but stopped at ENOENT for the fresh IM4M-hash Preboot file. | Incorrect test premise; no SEP IMG4 acceptance in this boot. |
| The saved Preboot `sepi` was an older mismatched provisioning copy | Read-only inspection found exact 24C101 `sepi` signed with the saved ticket at the saved-ticket path. The older archived copy is separate. Earlier A22/A23 boot-time bytes were not captured. | Incorrect attribution; earlier file bytes unproved. |
| Generic `firmware` upload would preload fresh `sepi` | The live-nonce boot still made `seputil` read the absent Preboot file and panic. | Device-disproved as a sufficient preload. |
| Redirecting iBEC's `sepfw-path` default would affect recovery `bootx` | That property is used by the on-disk boot function, outside recovery `bootx`. The candidate was disabled before boot. | Host-disproved for this boot path. |
| `rsepfirmware` necessarily rejects `sepi` by its W4 type | `sub_ca4c0` admits `rsep`, `sepi`, and `stg1`; W4 is overwritten before the later range check. Empty command output does not establish device acceptance. | Incorrect static type claim; runtime acceptance unresolved. |
| One recovery BL redirect would publish a usable preload | The boot reached `seputil`, which took the absent/zero `sepfw-loaded` branch and hit the same missing file. Later exact ABI tracing found that the redirected callee expects an on-disk file path, while recovery passes a property key. The earlier missing-`X27` claim was corrected below. | Device-disproved as a sufficient patch, **not** a valid test of the stock preload wrapper. |

The latest control boot reached `backboardd` and `lockdownd` without panic.
Neither fresh-`sepi` boot reached `SEP accepted IMG4`, so neither answers
whether the earlier accepted-IMG4 boot lacked SEPOS execution or lost a
runtime message after the ACK. A guarded capture at `sub_2adb8`, the actual
property builder, is the smallest one-boot discriminator: if it is not
reached, the expected export path was bypassed; if reached, the two
preload globals can be checked at the point of publication. A later
post-ACK test should capture raw receive words before manager routing
alongside current-boot SEP trace data.

### Repository checkpoint and verification limit

The opt-in A20/A21/A22/A23 and endpoint-poll research resolvers remain
guarded to the exact clean 24C101 n104ap raw kernel. No production SEP
support claim follows from them. A focused Xcode Swift release build
completed. Of 17 selected exact-firmware resolver tests, the first 12
passed; the run was stopped while the thirteenth was executing at the
operator's direction to prioritize research. This is a partial test run,
not a full-suite pass. An earlier attempt using the host's `swiftly`
Swift 6.2 stopped at dependency-plugin compilation with an unsupported
`-target-arch-variant` argument, before compiling Liter8. The diagnostic
scripts, signed IMG4s, tickets, and serial captures remain in the private
`.ios2731` workspace; only their evidence paths and hashes enter Git.

### Two-branch iBoot property probe: terminal but nondiscriminating

After the operator supplied usbliter8 pwnDFU, the private
`fresh_sepi_property_branch_probe.py` performed the same fresh-ticket
16-member chain and `sepi` signing as the one-BL baseline. Its isolated
iBEC differed from the clean source at exactly three raw instructions:
`0x61bc` redirected the recovery call to `sub_cac70`, while terminal
`BRK #0xA31` at `0x2ae64` and `BRK #0xA30` at `0x2aeb8` bracketed the
second `sub_c9e10` preload-global test. Both nonces stayed stable after
iBEC, `rsepfirmware` returned host status 0 with no explicit rejection,
and `bootx` returned host status 0. The 7,468-byte serial segment at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-branch.serialis.snapshot-iboot-panic.raw`
has SHA-256
`5a9b0b22f5bdf97f409bf9dabf89fc92713c64622d6f1fa7078b6a7077562e12`.
It ended with `iBoot Panic` before kernel output. **The experiment failed
to distinguish the branches:** iBoot's serial panic omits the faulting
BRK address and immediate, and both inserted branches terminate the same
way. The baseline one-BL boot reached the kernel, so a marker firing is
consistent with the one changed experiment, but the serial does not prove
which marker fired. Do not repeat this two-marker layout unchanged.

After the next operator pwnDFU transition, the unchanged `.ios2731/Ramdisk`
control manifest and all 19 artifact hashes passed, and `fw boot` exited
0. The 237,692-byte control segment at
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-branch-control.serialis.snapshot-success.raw`
has SHA-256
`712de8b5add261cc1697f5b5cc7ae2545b96302702486c35919910384be6e719`.
It reached `Early boot complete`, `backboardd`, and `lockdownd` without
`panic(` or `iBoot Panic`. No erase or Preboot write ran.

The host follow-up corrected two further readings. First, the byte read
at `0xc9e70` is at runtime BSS `0x2878a8`, not on-disk `0x2708a8`; the
earlier raw-byte inspection used the wrong address. More importantly,
literal decoding shows that `sub_c9ea8` publishes `sepfw-loaded` from
`0x2ae78`, while `sub_c9e68` at `0x2ae94` gates only the later
`sep-boot-slot` property. The private `fresh_sepi_preload_gate_probe.py`
was disabled before boot because its proposed gate patch does not address
the missing `sepfw-loaded` property. The actual `sub_c9ea8` route looks
up `arm-io/sep` and, if found, calls the four-byte value-1 setter at
`0xc9f14`. Exact `seputil` disassembly reads the same
`IODeviceTree:/arm-io/sep` node and requires four-byte nonzero
`sepfw-loaded`; there is no established path or value-width mismatch.

The corrected preload-size trace shows that the zero return from
`sub_ca2cc` does not by itself prove the published size is nonzero.
The size stored at `0x2878f0` comes from an output slot filled by the
`sub_ca4c0` verifier, through `sub_68de8`/`sub_68b70`; the slot begins
zero, while the adjacent allocation ceiling is `0x2000000`. Whether that
verifier can return success with a zero selected payload size for this
`sepi` IMG4 is still under host review. A one-site terminal setter-entry
candidate, `fresh_sepi_property_setter_probe.py`, changed only the
recovery BL at `0x61bc` and the setter BL at `0xc9f14`. Its device result
follows.

### One-site `sepfw-loaded` setter probe: setter was not reached

The operator supplied the same phone in usbliter8 pwnDFU and authorized the
one-site probe. `fresh_sepi_property_setter_probe.py` signed the full
16-member chain and exact 24C101 `sepi` against the live AP and SEP nonces;
post-iBEC nonces were unchanged. Its isolated iBEC IM4P changed only the
recovery BL at raw `0x61bc` (`sub_cb21c` to `sub_cac70`) and the
`sepfw-loaded` setter BL at raw `0xc9f14` to `BRK #0xA32` (`40 46 21 d4`).
IMG4 extraction round-tripped the signed iBEC. The `rsepfirmware` host
command and `bootx` each exited 0 without an explicit device acceptance
response. These host statuses do not prove a populated preload.

The Serialis bytes for this boot were read directly from `capture.raw`,
starting at absolute offset `7457022`. The immutable 95,505-byte segment
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-setter.serialis.snapshot-seputil-panic.raw`
has SHA-256
`fa9e58d7e392ae663a70894c115d6cf6840f3fc6d30f9cba4bf32eaa2e0e788a`.
It contains no `iBoot Panic` or setter marker. The kernel reached
`init_data_protection`, which logged ENOENT for the exact fresh ticket-hash
path
`/private/preboot/A1E21F9A8A05C3D1D8491A7A979DE681657C9B8A84BC24945F23F141E2861167B7A8FEFF84E457B28115C6A80F707148/usr/standalone/firmware/sep-firmware.img4`.
`seputil[6]` exited with status 5 and triggered the panic. There was no
`SEP accepted IMG4`, `SEP/OS is alive`, or A23 marker in this boot.
SHA-384 of this boot's fresh IM4M equals the logged 96-hex Preboot
directory, confirming that the path belongs to the ticket minted for this
same boot.
Because raw `0x2ae5c` calls the two-global check and branches around the
publisher at `0x2ae60`, while `sub_c9ea8` can also skip its setter if the
`arm-io/sep` node lookup fails, the direct observation proves only that the
setter was not reached. Which of those earlier conditions failed is not
yet captured. This boot disproves the one-BL recovery redirect as a
sufficient way to bypass the absent Preboot file; it does not test the
post-IMG4 missing `0xfd` route.

The serial span immediately before this diagnostic, from absolute offset
`7432312` to `7457022`, belongs to the *preceding* control boot. Its
24,710-byte immutable tail snapshot
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-setter.prior-control-tail.snapshot-xart-panic.raw`
has SHA-256
`4b5bef9b0bdd599fbf54290e62d671f8d72ca49d3874543c52a35ce4fb7d60f4`.
After the earlier early-boot snapshot, that control timed out for endpoint
`0x78617273` in `AppleSEPManager::_getServiceFromEndpointName` and panicked
at `AppleSEPManager::_setPowerState`: `nullptr != xartSEPSlaveEP()`.
The earlier control record therefore establishes successful *initial*
userspace boot, not long-term SEP stability. This tail was separated from
the new probe at the next `======== Start of iBoot serial output` marker;
the two panics are different boot sessions.

After the operator returned the phone to usbliter8 pwnDFU, the unchanged
`.ios2731/Ramdisk` manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`
and all 19 members passed hash checks. `liter8 fw boot` host commands exited
0. Reading Serialis `capture.raw` directly from absolute offset `7552527`,
the immutable 262,942-byte snapshot
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-setter-control.serialis.snapshot-userspace.raw`
has SHA-256
`43923308ec6d32edc724c609b93200cb9fa2034342b36c8f4d121039f5da3230`.
It includes one `SEP accepted IMG4`, early boot completion, `backboardd`,
and `lockdownd`, with no `SEP/OS is alive`, `panic(` or `iBoot Panic` at
this checkpoint. This is a snapshot of initial userspace progress, not a
long-term stability claim. No erase or Preboot write ran.

One host-only follow-up considered whether `sub_2ba04` had cleared the
preload globals at `0x2bb50` before the DeviceTree setter. That reading
used raw address order and was **incorrect** for the two direct recovery
branches of `sub_272ac`: the main branch calls `sub_2adb8` at `0x2771c`
before `sub_2ba04` at `0x284d0`, while the alternate branch calls the
builder through `sub_28728` at `0x28828` and skips `0x284d0`. Skipping
cleanup at `0x2bb50` is therefore not a justified fix. The failed
pre-builder global check or `arm-io/sep` lookup remains to be isolated.
That alternate function's later `sub_2ba04` call at `0x29e3c` also
follows its DeviceTree builder.
Exact iBEC `sub_c9dc0` has only two direct B/BL callers: `0x2bb50`,
after `sub_cbf80` copies the 0x28-byte preload descriptor, and
`0xcaf24`, an error path after `sub_cac70` returns nonzero. On the
patched recovery BL path, a nonzero return would send `bootx` into its
error/retry branch at `0x61c4`, so kernel progress supports loader W0=0
but does not expose either preload global. No property-only bypass or
cleanup skip is justified by these instructions.

The next private `fresh_sepi_property_global_probe.py` is exact-build
host-preflighted. It retains the recovery BL at `0x61bc` and changes
only the positive arm after the two-global check at raw `0x2ae64` from
`ADRP X0` (`60 08 00 f0`) to `BRK #0xA33` (`60 46 21 d4`). The zero
branch at `0x2ae60` skips the marker. This one-site discriminator can
separate the zero-global branch from a later `arm-io/sep` lookup failure;
the outcome follows.

### Positive preload-global branch probe: branch was not taken

The operator returned the phone to usbliter8 pwnDFU and authorized the
one-site diagnostic boot. The exact-build host preflight passed; the
script minted a ticket bound to both live nonces, signed and round-tripped
the 16 chain members and `sepi`, and checked stable nonces after iBEC.
The isolated iBEC changed only the recovery BL at raw `0x61bc` and the
positive-branch instruction at raw `0x2ae64` to `BRK #0xA33`.
`rsepfirmware` and `bootx` host commands exited 0 without a device-side
acceptance acknowledgement.

Serialis `capture.raw` was read directly from absolute offset `7817218`.
The immutable 97,684-byte segment
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-global.serialis.snapshot-seputil-panic.raw`
has SHA-256
`d4228deb2536c281f4e44f30cc10a00506409848cd845a6f42897bd87e8b252b`.
It contains no `iBoot Panic`. The kernel reached `init_data_protection`,
which failed to open
`/private/preboot/C831AE68AE0D1C2B3D3A5BE1E9FFB68FA8061AB76D36DA9EB0F0BE38453D7DA22464C41C1AFC2ADC5902A73166F01B5D/usr/standalone/firmware/sep-firmware.img4`;
`seputil[6]` exited with status 5 and panicked. The directory equals
SHA-384 of this boot's fresh IM4M. There was no `SEP accepted IMG4`,
`SEP/OS is alive`, or A23 marker, so this boot again stopped before the
runtime mailbox question.

The earlier two-arm probe panicked in iBoot, proving that the DeviceTree
builder reached one of its marked arms in that otherwise comparable
boot. This single positive-arm probe reached the kernel. **Inference,
bounded by the same host-preflighted path:** `sub_c9e10` returned zero at
`0x2ae5c..2ae60`, so the preload pointer at `0x2878d0` or payload size
at `0x2878f0` was zero when the builder ran. The previous setter-entry
probe also did not fire. A node-name mismatch is no longer the leading
cause for this run; the exact zero field and how it became zero remain
unproved. Do not force `sepfw-loaded=1` without a validated descriptor.

After the operator returned the same phone to usbliter8 pwnDFU, the
unchanged `.ios2731/Ramdisk` manifest and all 19 members passed hashes.
The verified control `fw boot` host commands exited 0. Directly read
Serialis `capture.raw` from absolute offset `7914902`; the immutable
249,240-byte snapshot
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-property-global-control.serialis.snapshot-userspace.raw`
has SHA-256
`cd20eec69f1a51b7cbd5825ce50f0c99763190aeea7c65ee34b7fdf40e1ea685`.
It reached `SEP accepted IMG4`, early boot, `backboardd`, and
`lockdownd`, with no `SEP/OS is alive` or `panic(` at this checkpoint.
This does not establish durable SEP recovery. No erase or Preboot write
ran.

Host review after the zero-global probe found a concrete carrier mismatch
in the experimental scripts. The working baseline `fresh_sep_ticket_probe.py`
uploads fresh `SEP.img4` (`rsep`) through `rsepfirmware`; the preceding
fresh-`sepi` probes omitted that upload and sent only `SEPPreload.img4`
(`sepi`) through the same command. The command's host exit 0 was not a
device-side acceptance acknowledgement. The exact source `rsep` and
`sepi` IM4Ps are both 6,980,974 bytes and differ only in their four-byte
IM4P type at offsets `13..16`; their encrypted firmware payload bytes are
identical. This does not prove that iBoot's deeper signed-type policy
accepts `rsep` through the `sepi` preload helper.

The instruction-level write audit shows `sub_ca2cc` requires a nonzero
allocation at raw `0xca428` before its success stores at `0xca49c..ca4a8`.
The pointer is stored first; the selected payload size comes from the
verifier's output slot. `sub_c9dc0` has only two direct callers, after
DeviceTree construction at `0x2bb50` and on a loader-error branch at
`0xcaf24`. **Inference:** if the patched `sub_cac70` returned success and
`sub_ca2cc` ran its success path, a zero selected size is the likely
reason the later two-global test failed. Neither global was read on the
device, and an omitted carrier may have changed which parser path ran.

The private `fresh_rsep_carrier_preload_probe.py` is host-preflighted with
only the guarded iBEC recovery BL at `0x61bc`. It checks the exact
`rsep`/`sepi` payload relationship, signs the chain and `rsep` to the
live nonces, and uploads fresh `SEP.img4` through `rsepfirmware` without
a second `sepi` command. This is a direct test of carrier delivery and
preload, not a demonstrated SEP fix. The result follows.

### Fresh `rsep` carrier with one-BL preload redirect: still no preload

The operator supplied usbliter8 pwnDFU for this candidate. The script
signed and round-tripped all 16 chain members, including fresh `SEP.img4`
(`rsep`), against the live AP and SEP nonces. Its exact iBEC changed only
the recovery BL at raw `0x61bc`; host preflight checked the clean iBEC
hash, original instruction, `rsep`/`sepi` four-byte-only source delta,
and saved-ticket IMG4 roundtrip. AP and SEP nonces stayed stable after
iBEC. `rsepfirmware` with fresh `SEP.img4` and `bootx` each returned host
status 0 without a device-side acceptance acknowledgement.

Direct reading of Serialis `capture.raw` from absolute offset `8172122`
produced the immutable 98,260-byte segment
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-rsep-carrier-preload.serialis.snapshot-seputil-panic.raw`,
SHA-256
`fa0840a7ee92700f5c1a8abb9864e339f1fc204dda9eae15518603ce93b51caf`.
At logical line 1608, `init_data_protection` again reported ENOENT for
the exact fresh-ticket SHA-384 Preboot path's `sep-firmware.img4`; at
line 1612, `seputil[6]` exited with status 5 and panicked. The logged
96-hex directory equals SHA-384 of this boot's fresh IM4M. There was
no `SEP accepted IMG4`, `SEP/OS is alive`, or A23 marker.

The earlier omission of the `rsep` carrier was a real test-design error,
but supplying that carrier alone did **not** make the one-BL preload
usable or advance past `seputil`. The exact loaded descriptor, selected
size, and deeper type policy remain unobserved. Do not attribute this
failure solely to `rsep` versus `sepi` tagging or to Preboot without a
new verifier artifact. This boot again cannot explain the older
post-IMG4 missing `0xfd` message.

The host callsite comparison explains why the one-BL redirect was an
incomplete substitute for normal preload. The on-disk boot path resolves
`sepfw-path` at `0x1900..1920`, prepares a file-backed descriptor through
`sub_c09d8` at `0x1968` and `sub_e5350` at `0x1998`, then passes its
descriptor quartet to full wrapper `sub_caed8` at `0x1a50`. Recovery
`bootx` instead passes the `/boot/sep-firmware` key and table quartet at
`0x61a4..61bc` to stock `sub_cb21c`; our one-BL experiments called the
narrower `sub_cac70` with that recovery provider. The X0–X3 layout is
compatible, but the provider and wrapper setup differ. `sub_caed8` is
not a safe one-BL replacement because it expects additional X4–X7 and
stack setup. `sub_ca2cc` can return zero after storing a nonzero pointer
and a zero verifier-selected size; the exact reason this recovery
descriptor selects zero is not proved by the current serial or host
disassembly. A direct size branch at `0xca4a8` is possible, but would
only verify that value, not deliver firmware or resolve `0xfd`.

The exact clean-kernel consumer makes a property-only patch unsafe.
`AppleSEPManager::start` looks up `sepfw-loaded` at
`0xfffffff0091a536c..5388`; when present it constructs
`AppleSEPFirmware` with manager+`0x180` at `0x91a538c..5398`. That input
comes separately from `AppleA7IOPNub`+`0x90` at `0x91a4a30..4a38`, and
the firmware constructor stores it at firmware+`0xb0` (`0x91932a8`).
`sub_2ba04` also transfers its 0x28-byte preload descriptor through
`sub_cbf80` only when the same nonzero pointer and size check succeeds
at iBoot raw `0x2bb04..2bb50`. Stock `rsepfirmware` at
`0xcb39c..cb53c` does not directly call the `sepi` global writer
`sub_ca2cc`. A forced `sepfw-loaded` bit would make the kernel take a
preload path without evidence of a valid descriptor or its backing
bytes. The separate `sepfw-booted` property read at kernel
`0x91a6e28..e44` is not evidence of this preload.

After the operator returned the phone to usbliter8 pwnDFU, the unchanged
`.ios2731/Ramdisk` manifest and all 19 members passed hash checks. The
control `fw boot` host commands exited 0. Direct Serialis reading from
absolute offset `8270382` produced the immutable 190,932-byte snapshot
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-rsep-carrier-preload-control.serialis.snapshot-userspace.raw`,
SHA-256
`402abba3917ec855ceabbe5ef3ecbfa2bba4b76044e205bb60ec849d94a48756`.
It reached `SEP accepted IMG4`, early boot, `backboardd`, and
`lockdownd`; no `SEP/OS is alive` or `panic(` appears at this
checkpoint. This is initial userspace progress, not durable SEP recovery.
No erase or Preboot write ran.

### Post-IMG4 mailbox read boundary: host-only V4 trace

The exact `n104ap` DeviceTree `/arm-io/sep` compatible list includes
`iop,t8015`, and the 24C101 kernel's IOKit personality maps that name to
`AppleA7IOPV4`. This establishes the expected concrete processor class;
the class pointer was not read back on the phone. The clean kernel raw
SHA-256 is `4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1`.
The V4 windows below are byte-identical in the device-tested A22/A23 raw
kernel, SHA-256
`d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d`.

At `AppleSEPManager` receive callback
`0xfffffff0091a5bd0..0xfffffff0091a5bf0`, the processor vtable `+0x5a8`
call uses `X0=processor`, `W1=0`, `X2=&8-byte mailbox word`, `W3=0`.
`CBNZ W0` at `0xfffffff0091a5bfc` skips manager dispatch on a read error.
The V4 `+0x5a8` target is `0xfffffff00827d688` (raw `0x1279688`): its
`0x827d69c..0x827d6cc` wrapper moves the word output pointer to `X1`,
sets a one-word count at `[FP-4]`, and calls V4 `+0x5d8` at
`0xfffffff00827d6f8` (raw `0x12796f8`). These are the ABI path before
any `0xfd` Discovery decision. `ipsw kernel cpp --methods -c AppleA7IOPV4`
on the exact clean KC resolves that class's vtable at
`0xfffffff007cd9d20`, with authenticated slots `+0x5a8` ->
`0xfffffff00827d688`, `+0x5d8` -> `0xfffffff00827d6f8`, `+0x658` ->
`0xfffffff00827d870`, and `+0x668` -> `0xfffffff00827e0e4`. This
verifies the static V4 slot map; the manager's dynamic processor pointer
was not captured, so use of V4 on this boot remains inferred from the
`n104ap` DeviceTree and IOKit personality.

The V4 reader's raw `0x1279794` sets MMIO offset `0x810c` and calls
vtable `+0x668`; raw `0x12797b4` masks the returned status with
`0xF00000`. The `CMP`/`CCMP`/`B.NE` at `0x12797b8..0x12797c4` requires
pending bits and a nonzero count. Otherwise it returns `0xE00002D8` at
`0x12797c8..0x12797d0` before fetching a mailbox word. The pending path
calls V4 `+0x658` at `0xfffffff00827d870` (raw `0x1279870`): raw
`0x1279874..0x1279884` loads the MMIO mapping from `[X0,#0x100]`, adds
`0x8830`, reads two 64-bit words with `LDP`, and writes them to that
reader's entry buffer. The raw offset is `0x1279870`, **not**
`0x127d870`; the raw kernel's VA-to-file mapping includes a `0x4000`
difference.

The A22/A23 boot saw the `0xff/0x6a` IMG4 ACK through this receive chain,
but no later normal `0xfd` route or `SEP/OS is alive` event. The static V4
trace gives a concrete earlier place where a post-ACK message can stop:
no callback, a `0x810c` no-pending return, or a fetched word that fails
later routing. **No post-ACK callback count, status value, return value, or
raw word has been measured.** This does not yet choose between SEPOS not
executing/announcing and an AP transport failure. Manager state 5 is set
before the ACK, so a terminal trap gated only on state 5 could catch an
earlier Booter reply. V4's `IDLE_STATUS` at MMIO `0x8000` is another
readable register, but its bits are not established as SEPOS execution
evidence. The next useful discriminator is bounded nonterminal telemetry
of callback entry, status `0x810c`, read return/word, and manager
state/power in one boot, correlated to the IMG4 ACK. No phone action was
taken for this host trace.

### Manager receive serial diagnostic: device-tested failure

A guarded host-only builder in the private run directory produced a
24C101 `n104ap` kernel from the device-tested A22/A23 raw image. The input
SHA-256 is `d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d`;
the diagnostic raw SHA-256 is
`3b5e50050d3f5ce462ab20ecf06e8d0b7e64e259837810191eab1eb441bdbcf4`.
Its exact 13 instruction preimages and replacements are recorded in
`.ios2731/sep-research/sep-live-boundary-24C101/manager-rx-serial.24C101.json`
and `MANAGER_RX_SERIAL_DIAGNOSTIC.md` beside it. The complete raw diff
changes 82 bytes in six runs. The authenticated processor `BLRAA`,
the A22/A23 traps, and normal endpoint dispatch remain byte-identical.
The guarded word record is below (raw offset, original word, diagnostic
word, all as decoded little-endian ARM64 instructions):

| Raw | Original | Diagnostic |
| --- | --- | --- |
| `0x21a1bfc` | `35001080` | `35000120` |
| `0x21a1c20` | `b9400309` | `f90003e0` |
| `0x21a1c24` | `721c793f` | `f90007e8` |
| `0x21a1c28` | `54000180` | `90feff60` |
| `0x21a1c2c` | `d360fd02` | `91060800` |
| `0x21a1c30` | `2a0803e1` | `94008d9c` |
| `0x21a1c34` | `52800400` | `b94003e0` |
| `0x21a1c38` | `72b04120` | `35000ea0` |
| `0x21a1c3c` | `d2800003` | `d503201f` |
| `0x21a1c40` | `d2800004` | `d503201f` |
| `0x21a1c44` | `d2800005` | `d503201f` |
| `0x21a1c48` | `94008f9a` | `d503201f` |
| `0x21a1e08` | `34fff0c0` | `17ffff86` |

The patch redirects initial and subsequent manager receive results through
the old optional kdebug block. It logs the read return code and output slot
through the kernel's stock serial logger stub, restores `W0`, then takes the
original error cleanup or endpoint dispatch. The format lives in a verified
62-byte mapped zero section-alignment gap, not over an existing string. A
stock EP0 callsite and the root KC fixup establish the logger target and
Apple arm64 stack-vararg ABI. On a nonzero read return, the output slot may
be the `0xAA` sentinel or an earlier word; only a zero return makes it a new
mailbox word. The logger is not rate-limited, so a high callback rate could
affect timing or fill the serial capture. The original optional kdebug event
is replaced in this diagnostic.

The isolated 19-artifact boot set is
`.ios2731/sep-research/Ramdisk.A22-A23.manager-rx-serial.host-preflight/`,
manifest SHA-256
`28601cac4687dade9cc3050ec5da953ad1f6b88c7f81d13e37cc03a61c91aec1`.
All artifact hashes match the manifest; only `Kernelcache.img4` differs from
the device-tested A22/A23 set. The repacked IM4P and ticket-bearing IMG4
were verified by Liter8. The active `.ios2731/Ramdisk/` remains the 19-member
verified control after the diagnostic upload. The device result is below.

### Booter launch order and SEP-silence countercheck

**Launch-order correction.** The AP boot send occurs before the `0x6a`
ACK. In the exact 24C101 manager bootstrap at
`0xfffffff0091a6e54..6e60`, `X0` is Booter (manager+`0xe8`), `X1` is
`AppleSEPFirmware` (manager+`0xe0`), `X2` is the boot flag, `X3` is the
shared buffer (manager+`0x128`), and `X4` points to two flag bytes for
Booter `bootSEP` at `0xfffffff00919da24`. With a nonnull firmware
descriptor, `0xfffffff00919e148..e174` builds an EP0 packet with opcode
byte `0x06` (the other branch uses `0x08`). At `0x919e17c..e19c`,
Booter vtable+`0xe8` sends it with `X0=Booter`, `X1=&packet`, `X2=0`,
`W3=1`. That endpoint method at `0x9191dc0` forwards through manager
vtable+`0x568` (`0x91a83a8`) toward the processor send. Booter checks
the result and then logs `SEP booting`.

With nonnull firmware and shared buffer, `0x919e23c..e270` sends the
shared-buffer descriptor to endpoint `0xfe` through the same manager
send path and checks its return. The A22/A23 serial records `SEP booting`,
then `Shmbuf for SEP: { slave addr = 0x3e90000, size = 0x70000 }`, then
`SEP accepted IMG4` (recorded lines 1667, 1670, 1685). Booter only
then waits at `0x919e2c8..e2d0` for +`0xa9` to clear. The `0x6a` ACK
branch clears that wait flag and sets +`0xb2=0x65`; it contains no
subsequent AP launch send. The manager bootstrap, Booter send and wait,
endpoint forwarder, ACK, firmware constructor, and firmware-byte setter
instruction windows are byte-identical in the clean and device-tested
A22/A23 raw kernels. Thus the absent iBoot preload descriptor does not
statically skip the observed descriptor-fed AP boot send. An accepted
IMG4 and successful send returns still do not prove SEP jumped into
SEPOS. That execution boundary remains unmeasured.

The ACK check is narrower than its log wording suggests. The Booter
callback at `0xfffffff00919ce44` dispatches `0x6a` by opcode alone; its
separate opcode-zero path would report `SEP Boot failure`, which the
A22/A23 serial does not show. After the `0x6a` handler clears +`0xa9`,
the wait helper at `0x919d4dc` returns zero when that flag's bit 0 is
clear. `bootSEP` treats this as success at `0x919e2d4..e2f4` without an
AP-side SEP-nonce comparison or SEPOS-alive check. This **does not**
establish whether SEP itself can send `0x6a` for a stale-nonce image and
fail later; that SEP-side behavior has not been measured. The A22 live
SEP nonce and historical Preboot `sepi` bytes were not captured, so a
stale runtime ticket remains a candidate rather than a cause.

The exact Booter EP0 callback at `0xfffffff00919ce44` extracts opcode bits
16..23. Its `0x6a` branch logs `SEP accepted IMG4`, clears booter+`0xa9`,
stores `0x65` at booter+`0xb2`, and wakes the waiter through booter+`0x120`
and +`0x108`. That acknowledgement is separate from the EP0 `0x15` route
through controller `0xfffffff00919b4f4..b658` to manager action
`0xfffffff0091aa348`. In state 5/power 2, that action stores manager state
8 and logs `SEP/OS is alive` at `0xfffffff0091a8ee4..8f00`. A word with
low byte `0xfd` takes the Discovery route at
`0xfffffff0091a5cd0..d28`. All these messages depend on the earlier
manager processor read; the Booter ACK does not prove SEPOS execution.

The `boot-sep` SEP-silencing patches were checked as a possible AP-side
cause. Clean paging-off at `0xfffffff0091a63f4..6444` conditionally logs
an error, then calls `0xfffffff0091ad080` with zero count; that callee
returns before any trace work. Its forced-success stub therefore omits a
log and zero-count call on this path. The `didTimeout` entry stub at
`0xfffffff0091a5a60..5a64` masks a later state-5/6 failure report, but
does not alter receive routing. The `notify-active` NOP at
`0xfffffff0091a8ffc` executes after the alive log; the two set-power
NOPs at `0xfffffff0091aa074` and `0xfffffff0091aa0a4` are in the
power-off path. The A22/A23 serial shows power 0->2 before the ACK and no
paging-off line. These static paths do **not** establish a cause for both
missing `0x15` and `0xfd`. If the next boot shows no post-ACK callback,
that still will not alone distinguish absent SEPOS output from lost AP
interrupt delivery; SEP-side status or timeout-time MMIO would then be
the direct discriminator.

Restoring only `didTimeout` was considered and rejected as the next boot.
The Booter action arms manager+`0xf8` for `boot-timeout-ms + 5000` (stock
fallback 60000 ms); this is the `didTimeout` callback. The separate
manager+`0x100` timer fires at 10000 ms, rearms itself, and calls
`sepPanicCheck`; neither timer path reads the V4 `OUTBOX_CTRL` register.
The A22/A23 panic calendar is about 12 seconds after the ACK, before the
default 65-second `didTimeout`. Its full stock failure dump therefore
would not have appeared in that run. Restoring `sepPanicCheck` alone would
only expose its trace-count panic condition, not mailbox pending status.
These are host instruction and observed-timing conclusions; a shorter
device property for `boot-timeout-ms` was not read back.

### Manager receive serial diagnostic: early interrupt-context panic

The operator returned the same phone to usbliter8 pwnDFU. The diagnostic
19-artifact set above was staged at `.ios2731/Ramdisk/` after verifying
its manifest and every member. `fw boot --work-dir .ios2731 --board n104ap
--python .venv/bin/python3` exited 0 after `bootx`. The host immediately
restored the verified control set at `.ios2731/Ramdisk/`; the diagnostic
set and its manifest remain isolated. No erase or Preboot write ran.

Direct Serialis reading from absolute offset `8546692` produced the
immutable private snapshot
`.ios2731/sep-research/sep-live-boundary-24C101/manager-rx-serial.serialis.snapshot-panic.raw`
(101,234 bytes, SHA-256
`f23ef06a24e6e531099354f0d0fecde975e07bab5007ace13c816f868a35e027`).
It contains **no** `L8 SEP RX` line and **no** `SEP accepted IMG4`.
Instead, `seputil` PID 6 panicked at
`Console I/O from interrupt-disabled context @serial_console.c:174`.
The panic stack LR `0xfffffff0366a5c34`, minus the recorded KC slide
`0x2d500000`, is `0xfffffff0091a5c34`, the instruction immediately
after the diagnostic logger `BL` at raw `0x21a1c30`. This directly
ties the failure to our injected synchronous serial call in the SEP
receive callback. The earlier static logger ABI check was correct but
missed this runtime context restriction. This boot yielded **no**
post-ACK return code, mailbox word, or evidence about SEPOS execution.

After the operator's next pwnDFU transition, the already restored
19-artifact control manifest and members reverified. Its `fw boot`
host commands exited 0. Direct Serialis reading from absolute offset
`8647926` produced the immutable private snapshot
`manager-rx-serial.control-after-panic.serialis.snapshot-userspace.raw`
(197,472 bytes, SHA-256
`c025489bfef020b4be327edf38841037d6ef7b252f439aefe166a0098f7c4795`).
It includes `SEP accepted IMG4`, `backboardd`, and `lockdownd`, with no
`SEP/OS is alive` or panic marker at that checkpoint. This verifies
initial userspace recovery, not durable SEP service.

**Correction:** no synchronous console call belongs in this callback.
The next direct probe must use an interrupt-safe mechanism, such as a
terminal `BRK` guarded to a *new* callback invocation after the `0x6a`
ACK, or defer telemetry to a context where interrupts are enabled. A
trap on manager state 5 alone is insufficient because state 5 precedes
the ACK. No candidate replacement has been device-booted yet.

### A24 post-ACK first-read trap: device-tested negative

The replacement avoids callback I/O. It starts from the device-tested
A22/A23 raw kernel, SHA-256
`d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d`,
and produces exact-24C101 `n104ap` raw SHA-256
`72a2d7b056954bb3f88f64c8187d61ae647f3a98d42ba724823e24cb4d7f71b3`.
The guarded builder and exact preimage record are private at
`.ios2731/sep-research/sep-live-boundary-24C101/post-ack-probe/`.

At callback entry raw `0x21a1b70`, the original
`LDR X0,[X0,#0x88]` is replaced by a branch to a 72-byte cave in the
already stubbed, unreachable `didTimeout` body at raw `0x21a1a68..ab0`.
The cave null-checks manager+`0xe8` (Booter), samples its +`0xb2`
halfword, and stores whether it equals `0x65` in unused callback
`[SP,#8]`. It replays the original load and returns to `0x21a1b74`.
The `0x6a` IMG4 ACK itself stores `0x65` at Booter+`0xb2`, so the
callback invocation processing the ACK sampled its prior state and
cannot trip this guard during its later drain loop. The observed A22/A23
pre-ACK status sequence was 1/2, not `0x65`; payload-derived Booter
status writes make this guard a build-and-sequence-specific inference,
not a universal last-opcode proof.

At first read return raw `0x21a1bf4`, the original
`LDR X8,[SP,#0x10]` branches to the cave's second half. If the entry
flag is zero it replays the load and resumes. If one, `BRK #0xA24`
captures `W0`=reader return, `X1`=output slot, `X2`=manager, and
`W3`=current Booter status. Only `W0=0` makes `X1` a newly fetched
word; on error it may be the initial `0xAA` sentinel. An absent A24
could mean no new callback, a blocked first read, or a changed Booter
status; it cannot alone prove SEPOS silence. The authenticated read
`BLRAA`, callback setup, ACK handling, A22/A23 traps, and dispatch
remain byte-identical. Independent whole-file comparison found only
the two hook words and 72 cave bytes touched (74 bytes actually differ).

The isolated signed 19-artifact set is
`.ios2731/sep-research/Ramdisk.A24.post-ack-manager-first-read.host-preflight/`,
manifest SHA-256
`ed443ea34b33edeb49f3962079503a47b397ec1abb08d197962694ef15ec6fcf`.
All hashes match; only `Kernelcache.img4` differs from A22/A23. Its
embedded IM4M exactly matches the saved `.ios2731` ticket, and the
IMG4 contains one A24 BRK and none of the failed serial logger format.
The active `.ios2731/Ramdisk/` remains the verified control. **A24 has
now been device-booted.** The operator supplied usbliter8 pwnDFU;
`irecovery -q` returned `CPID: 0x8030`, `BDID: 0x04`, and
`PWND: usbliter8`. Both 19-member manifests passed hash checks before
upload. The A24 `fw boot` host command exited 0, and the host restored
the original `.ios2731/Ramdisk/` directory and reverified both
manifests immediately afterward. No erase or Preboot write ran.

Direct Serialis bytes from absolute offset `9048491` produced the
private immutable snapshot
`.ios2731/sep-research/sep-live-boundary-24C101/post-ack-probe/A24.serialis.snapshot-panic.raw`
(229,481 bytes, SHA-256
`999d047e70f520f06ad7cd9e79eb1c8715ab206f61781c239c572e8b5cfefb90`).
It contains one `SEP booting`, one `Shmbuf for SEP`, one `SEP accepted
IMG4`, 121 `no sks endpoint to send to`, and one `Failed to initialize
SEP` panic. It contains no A24 trap, no `SEP/OS is alive`, and no `0xfd`
marker. The terminal trap's absence means no **qualifying first read
return** was captured after the ACK. It does not establish that SEPOS
failed to execute: a missing new callback, a read that did not return,
or the Booter-status guard changing all remain possible. A25v2's timer
MMIO read is the next direct discriminator after a verified control
boot. The host control set was restored immediately after A24 upload.

The blocked-read alternative has an exact instruction path. In clean
24C101 V4 `+0x5d8`, the authenticated `+0x620` call at
`0xfffffff00827d758..d770` precedes the `+0x668` read of
`OUTBOX_CTRL` at `0x827d784..d79c`. V4 `+0x620` at
`0xfffffff00827e058..e08c` loads processor+`0xe0` and calls
`0x827e92c`; its resolved kernel target is
`0xfffffff00a3a4c38`. That target uses `LDXR`/`CASA` on the lock word
and `WFE` when it is nonzero (`0xa3a4c48..c64`). The matching V4
`+0x628` releases/restores after the mailbox read. Thus a callback
waiting for this lock could fail to reach A24's post-return trap, even
with a pending outbox word. No runtime lock value or owner was captured,
so contention is a **candidate**, not the finding. A25 and A25v2 deliberately
reads `OUTBOX_CTRL` through the checked MMIO mapping without this lock.

After the operator supplied a new usbliter8 pwnDFU transition, the
unchanged 19-member `.ios2731/Ramdisk/` control manifest and every
member reverified. Its `fw boot` host command exited 0. Direct Serialis
reading from absolute offset `9277972` produced the private immutable
`.ios2731/sep-research/sep-live-boundary-24C101/post-ack-probe/A24.control-after-panic.serialis.snapshot-userspace.raw`
(247,142 bytes, SHA-256
`44ab06246e3301d6827a08874791af2ee48aafba43b47d47cb7d9374555987ee`).
It contains one `SEP accepted IMG4`, `backboardd`, and `lockdownd`, with
no `SEP/OS is alive` or panic marker at this checkpoint. This verifies
initial userspace recovery, not durable SEP service. No erase or
Preboot write ran.

### A25 10-second outbox-status fallback: host only, unbooted

If A24 has no post-ACK read return, the next direct question is whether
the SEP outbox has a pending word before the observed ~12-second AKS
panic. The private guarded A25 builder at
`.ios2731/sep-research/sep-live-boundary-24C101/timeout-mmio-probe/`
starts from the same device-tested A22/A23 raw SHA-256 and produces raw
SHA-256
`6cd80e9e42b5541d1888a511435e08695beff883aa6106019702eeea8a55e889`.
The isolated 19-artifact set is
`.ios2731/sep-research/Ramdisk.A25.timeout-v4-outbox.host-preflight/`,
manifest SHA-256
`22542732cf2ccb99a3c5fc0e4f92aab5f9d4a0cd5d298bec3361417631f0d75a`.
All 19 member hashes match. Only `Kernelcache.img4` differs from the
device-tested A22/A23 set; its SHA-256 is
`60baa8b405c2a774ece248d97746230daa14ecf61cee3d7fe350fbdb15a87b17`.
The active `.ios2731/Ramdisk/` remains the verified control, manifest
SHA-256 `190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
A25 has **not** been staged or booted.

One hook at raw `0x21a1b24` replaces `MOV X0,X19` with a branch after
the manager+`0x100` timer callback rearms its 10,000-ms timer. The
124-byte cave at raw `0x21a1a68..ae4` lies in the body of the A22/A23
stubbed `didTimeout` method. It requires manager state 5, actual power
2, nonnull processor and Booter, Booter status `0x65`, and an
authenticated processor vtable equal to one of the two exact V4
tables. It also checks the V4 MMIO mapping pointer. Only then does it
read one 32-bit word from mapping+`0x810c` (`OUTBOX_CTRL`) and execute
`BRK #0xA25` with `W0`=raw status, `W1`=manager state,
`W2`=Booter status, and `X3`=processor. Each failed guard replays
`MOV X0,X19` and resumes the original timer path. There is no console
call or MMIO write.

The two statically resolved V4 `+0x668` methods both load the same
mapping+offset; A25's read duplicates those instructions after the
vtable guard. V4 receive requires `OUTBOX_CTRL & 0x00f00000` nonzero
before fetching a word. A25 would measure that condition at the timer
instant, not establish SEPOS execution. If it does not fire, timer
scheduling, an earlier panic, or any failed guard remain possible.
Independent comparison found only the one hook and cave touched (114
bytes actually differ); the original `didTimeout` entry stub is
unchanged. The exact preimages and disassembly are in the private
builder and record. A25 was prepared as A24's fallback. A24 has since
been booted without a trap; the guard-complete A25v2 below supersedes
A25 as the next timer diagnostic.

### A25v2 timer guard and lock snapshot: device-tested

The private v2 builder and exact preimage record are under
`.ios2731/sep-research/sep-live-boundary-24C101/timeout-mmio-probe/v2/`.
It derives from the device-tested A22/A23 raw kernel and produces raw
SHA-256
`19ac1687212cae24c3c2a50bc4b5322368d3f78a09192e2ad619da019ece9189`.
The same manager+`0x100` 10-second timer hook at raw `0x21a1b24`
branches into the 124-byte dead `didTimeout` body. Unlike A25, **every
path from this hook reaches `BRK #0xA26`**, including guard failures;
there is no console I/O, MMIO write, or return to the timer callback.
Kuna disassembly confirms all 31 cave instructions and branch targets.
Whole-file comparison with the A22/A23 raw found only the hook and cave
changed (120 bytes actually differ).

At the trap, `W1` is 0 for a valid V4 MMIO snapshot, 1 for a null
processor, 2 for a non-V4 vtable, 3 for a null V4 lock pointer, or 4
for a null MMIO mapping. `W2` is Booter+`0xb2` or `0xffffffff` if
Booter is absent; `W3` is manager state, `W4` actual power, and `X5`
the processor pointer. Only with `W1=0`, `W0` is the raw
`OUTBOX_CTRL` at mapping+`0x810c` and `X7` is the raw lock word at
`*(processor+0xe0)`; `X8` is the mapping address plus `0x8000`, not
the `IDLE_STATUS` value. The lock and MMIO reads require an authenticated
vtable equal to one of the two exact V4 tables and nonnull pointers.
A nonzero lock word at this timer instant does not identify its owner
or prove why A24 did not return. A zero `W0 & 0x00f00000` says only
that V4 saw no pending outbox bits then. An absent A26 trap would mean
the callback did not reach the hook before another termination, or the
candidate was not executing; no guard silently exits.

The isolated 19-artifact set is
`.ios2731/sep-research/sep-live-boundary-24C101/timeout-mmio-probe/v2/Ramdisk.A25v2.timer-guard-reasons.host-preflight/`,
manifest SHA-256
`30f562abfc51a350e478f2234edf2a65d3d22e1bbdadfd3e837c8709d325f9be`.
All 19 members verify; only `Kernelcache.img4` differs from A25, SHA-256
`ce9c00dfc5bdc6d972cac25eebd4f208febf134eaf4ec9a58b40195f7662f2ce`.
The extracted IM4P payload matches the v2 raw and its embedded ticket
matches `.ios2731/apticket.im4m`. The active control manifest remains
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
A25v2 is more discriminating but deliberately terminal in any timer
state. The operator supplied the same phone in usbliter8 pwnDFU;
`irecovery -q` showed `CPID: 0x8030`, `BDID: 0x04`, and
`PWND: usbliter8`. Both 19-member manifests and all members verified.
The A25v2 `fw boot` host command exited 0, and the host immediately
restored the unchanged `.ios2731/Ramdisk/` control directory and
reverified both manifests. No erase or Preboot write ran.

Direct Serialis reading from absolute offset `9534097` produced the
private immutable
`.ios2731/sep-research/sep-live-boundary-24C101/timeout-mmio-probe/v2/A25v2.serialis.snapshot-a26-panic.raw`
(188,581 bytes, SHA-256
`49cf121d418c95a34238dc8c78d6e80fcd149d0074ca324b0b7c115540fba328`).
It has one `SEP booting`, `Shmbuf for SEP`, and `SEP accepted IMG4`,
then `Break 0x0A26 instruction exception from kernel` before the
earlier `seputil` panic. No `SEP/OS is alive` or `0xfd` marker appears.
The panic PC `0xfffffff04aff9ae0` minus its recorded kernel slide
`0x41e5c000` is unslid `0xfffffff0091a5ae0`, exactly the A26 `BRK`.
After stripping PAC bits, the saved LR points back to the timer hook
at unslid `0x91a5b24`.

The captured registers were `W0=0x00025501`, `W1=0`, `W2=0x65`,
`W3=5`, `W4=2`, and `X7=0`. `W1=0` proves the processor passed the
exact V4 vtable and pointer guards at the hook. The V4 reader's
required pending mask `0x00025501 & 0x00f00000` is **zero**; the lock
word was also zero at this ten-second instant. This excludes a
persistently pending V4 outbox word and a held V4 receive lock **at
that instant**. It does not prove SEPOS never executed, identify an
earlier or later transient, or establish a nonce failure. Together
with A24's absent post-ACK return, it makes a continuing AP outbox
backlog or lock hold a weaker explanation than SEP-side nonresponse.

After another operator pwnDFU transition, the verified 19-member
control set and exact device identity reverified. Its `fw boot` host
command exited 0. Direct Serialis bytes from offset `9722678` produced
the private immutable
`.ios2731/sep-research/sep-live-boundary-24C101/timeout-mmio-probe/v2/A25v2.control-after-panic.serialis.snapshot-userspace.raw`
(228,336 bytes, SHA-256
`f8baa602f1ec04a202fe325cc677ac1f2ce68e38f63cdd7e02491cd11ff2a0b5`).
It contains `SEP accepted IMG4`, `backboardd`, and `lockdownd` with no
panic marker at this checkpoint. This verifies initial userspace
recovery, not durable SEP service. No erase or Preboot write ran.

### Correction: recovery one-BL `sepi` preload ABI

The earlier recovery patch changed only iBEC raw `0x61bc` from the stock
`/boot/sep-firmware` helper call to `BL sub_cac70`. Host disassembly now
shows this is **not** an ABI-equivalent call. Recovery `bootx` sets
`X0` to the `/boot/sep-firmware` key, `X1=X0`, `X2=X0+0x13`, and
`X3=0x117cc8` at raw `0x61a4..61bc`. The genuine on-disk caller at
`0x1a18..1a50` additionally builds a writable 0x200-byte scratch/path
buffer and passes its start in `X4`/`X5`, end in `X6`, and the table in
`X7` to wrapper `sub_caed8`. That wrapper copies `X4` into `X27` at
`0xcaf08` before calling `sub_cac70` at `0xcaf14`. **Correction:** the
earlier claim that the inner helper needs this inherited `X27` was wrong.
Its `sub_11baa4` helper sets `X27` to the static table at `0xcbab0`
before the writer call. The decisive ABI mismatch is earlier:
`sub_cac70` passes its `X0..X3` to a file-backed read at `0xcad18`,
where recovery supplied the `/boot/sep-firmware` property key rather
than the on-disk `sepfw-path` file. The one-BL recovery result cannot
validate the stock preload ABI.

`sub_cac70` initializes its verifier-selected size output to zero at
`0xcacb4..cacb8`. `sub_ca2cc` can return success after storing a
nonnull allocation pointer to iBoot global `0x2878d0` and the selected
size to `0x2878f0` (`0xca49c..4a8`). An IMG4 parser success arm at
`0x20e78`/`0x20f70..f9c` copies a parsed first-dword length to that
output without a nonzero check. **Conditional inference:** if the
patched iBEC executed and this loader returned success in the earlier
boot, the absent positive preload-global trap points more strongly to
a zero size than a null pointer. No runtime value, parser arm, or
`X27` was captured in that earlier boot. The proposed zero-size
explanation was conditional and is not established. A property-only
`sepfw-loaded=1` change remains unsafe. The genuine writer carrier
documented below replaced this invalid call path.

The probe source is now tracked under
[`research/sep-24c101-probes/`](../../research/sep-24c101-probes/README.md),
with the original ignored scripts preserved. This keeps the failed one-BL
candidate reviewable without presenting it as a working preload route.

### Stock `rsepfirmware` handoff is `uStuff`, not `SEPFW`: host trace

In clean 24C101 iBEC, the `rsepfirmware` handler verifies the `rsep` type at
raw `0xcb46c..cb480` and its successful arm calls `sub_ca624` at `0xcb56c`.
That routine calls `sub_cc458` at `0xca8c8` to build a 0x28-byte allocation
descriptor, then copies it to global `0x287920` at `0xca8d4..8dc`. The
descriptor holds an allocation tuple at offsets `0..0x18` and a computed
size at `+0x20`. Later `sub_2ba04` copies it into a local descriptor at
`0x2bbd8`, publishes it as `uStuff` at `0x2bc24`, and releases the source
tuple at `0x2bc2c`. The separate `SEPFW` publication at
`0x2bb04..bb50` tests pointer and size globals `0x2878d0/+0x20`;
stock `rsepfirmware` does not set those globals.

The clean kernel's `AppleSEPFirmware::_init` separately looks up `SEPFW`
at unslid `0xfffffff009193804..3840` and `uStuff` at
`0xfffffff00919385c..389c`. It also pairs `SEPPatches` and `uStuff`:
the check at `0x91938a0..38cc` requires both present or both absent.
Thus a fresh `rsep` carrier cannot simply stand in for a `sepi` `SEPFW`
preload. A one-site alias would also give the two cleanup paths the same
allocation and risk freeing it twice. The `rsep` and `sepi` containers have
different signed FourCC digests even when their encrypted payload bytes
match. **Inference:** a valid independent `sepi` descriptor is necessary
for this specific preload route. The host `rsepfirmware` exit status did not
capture the device's descriptor globals, so its successful population on
that boot remains unproved. This trace explains why the carrier is not a
safe shortcut; it does **not** establish why the earlier saved-Preboot
post-ACK boot lacked SEPOS alive or `0xfd`.

The clean iBEC command table makes the recovery limit more explicit.
The `firmware` descriptor at raw `0x11a420..a448` points to handler
`0x4b44`; that handler obtains the upload range through `0x30ac4` at
`0x4b8c`, validates it at `0x4bc8`, and tail-calls the generic loader
`0x2e30` at `0x4c08`. The `rsepfirmware` descriptor at
`0x11a7e0..a808` instead points to `0xcb39c`. The generic loader uses
a callback table initialized at `0x2f18..2f30`, so its complete
indirect destinations remain a separate question. A scan of direct
callers in this clean image found `sub_ca2cc`, the `SEPFW` global
writer, called only from `sub_cac70` at `0xcadbc`; `sub_cac70` is called
only by the on-disk wrapper `sub_caed8` at `0xcaf14`; and that wrapper
is called by the on-disk boot path at `0x1a50`. Recovery `bootx` calls
`sub_cb21c` at `0x61bc`, not the on-disk wrapper. No address-taken
reference to the writer was found. **Bounded conclusion:** no stock
recovery command or `bootx` direct path populating `SEPFW` was identified
in this iBEC. An unobserved indirect callback is not excluded by the
direct-call scan, but the device-tested generic `sepi` upload also left
`seputil` on the Preboot path.

**Decision:** stop the recovery iBEC one-BL preload branch. A valid
replacement would need the on-disk wrapper's writable 0x200-byte path
buffer, its X4-X7 provider arguments, a verified nonzero `sepi`
descriptor, ownership separate from `uStuff`, and a ticket bound to the
same boot's live SEP nonce. None is supplied by the tested redirect.
The proven runtime consumer is the `seputil` selector-6 descriptor load.
Providing that caller with a current-ticket `sepi` from a RAM-backed file
in the *same boot* is a possible direct discriminator, but the file
staging and safe path selection have not been established. This is a
host design question, not a boot-ready patch. The saved-Preboot missing
`0xfd` cause remains unproved.

### Direct same-boot `sepi` route through SSHRD: host preflight

The exact extracted 24C101 restore ramdisk was attached read-only for
inspection, then detached. It contains Apple's signed
`/usr/libexec/seputil` (SHA-256
`c48486343ab1cce24a46aff081b7da97b9f180ff16d275210d840bd1543c15ee`)
with `com.apple.private.applesepmanager.allow` and
`com.apple.security.iokit-user-client-class = AppleSEPUserClient` entitlements.
Its long-option table at `0x100024000` maps `--load` to `f` and `--restore`
to `r`. The `--load` arm at `0x100002148..2164` selects selector 6,
passes the argument path to `0x100005374`, reads that file through
`0x100008634`, and reaches `IOConnectCallMethod` at `0x100008aa0` with
the file buffer in X4 and length in X5. `--restore` uses selector 7, so
`--load` is the correct comparison with normal `init_data_protection`.

The ramdisk launchd embeds a `Boot.data-protection` task, but that entry
has no `PerformInRestore` flag. At launchd `0x100045a24..5a8c`, the
boot-task helper skips such entries when restore-mode byte
`0x100087020` is set. The branch at `0x10004ad14..ad90` sets that byte
when `kern.bootargs` contains `rd=md0` or the ReleaseType names Restore or
Ramdisk; `IBSSRamdiskResolver` supplies `rd=md0`. The ramdisk has no
`/usr/libexec/init_data_protection` path, consistent with that gate.
**Inference:** SSHRD reaches login before an automatic `sepi` load, leaving
the manager eligible for one manual load. The manager's state and firmware
pointer at SSHRD login have not been read on this phone.

The clean kernel's `setFirmwareBytes` checks manager+`0xe0` is null and
manager+`0xdc` equals 2 at raw `0x21a2a00..a0c` before constructing
firmware. This rules out a post-userspace retry on the normal control,
which already reached state 5 with a firmware object. In SSHRD, the
proposed direct test is a same-session live-nonce `sepi.img4` uploaded to
RAM, followed by stock `seputil --load <RAM path>` and direct Serialis
capture for IMG4 ACK, alive, and `0xfd`. It avoids Preboot writes. The
private base builder is tracked at
[`research/sep-24c101-probes/sshrd-direct-sepi/`](../../research/sep-24c101-probes/sshrd-direct-sepi/README.md).
Its `--preflight` passed exact source, saved-ticket, control-manifest, and
disk-space guards. The operator approved the first host sudo for the
isolated build; it produced 18 verified restore artifacts without changing
the 19-member normal control.

### Direct same-boot `sepi` route: device result and correction

The SSHRD root is read-only, while `/mnt2` is persistent Data. The run
therefore baked fresh `sepi.img4` into a private APFS ramdisk copy at
`/liter8-sep-firmware.img4`, with no phone Data or Preboot write.
`direct_sepi.py --prepare` extracted and old-ticket-round-tripped all 17
IMG4 members. The saved-ticket bake check passed read-only mount,
repacked-DMG, and outer-IMG4 round trips. Two failed host bake attempts
remain in the ignored private run directory: a resize of the fixed-size
raw APFS image returned status 22 despite 35 MiB free, and a redundant
sudo install waited for credentials. The final bake used the writable
`-owners off` mount without sudo. The tracked script retains the
corrections. Disk stayed above 20 GiB free and memory above 40% free.

In the operator-directed boot, iBSS exposed live AP and SEP nonces; Apple
TSS returned a ticket for both; iBEC was signed before upload. The two
nonces remained stable after iBEC and before `bootx`. All 17 IMG4 boot
members and the exact 24C101 `sepi` were signed with that ticket; the
baked SSHRD path was verified by a read-only host mount. The private
18-member diagnostic manifest has SHA-256
`6756443c5879150f9eec43c0a89e4aecfa2273b5b17b252905502ee1c46348a1`.
SSHRD booted and the SSH helper confirmed `md0 on /`. The first load
attempt stopped at an incorrect `/usr/bin/grep` guard; the ramdisk has
`grep` on PATH, but not at that absolute path. It did not invoke
`seputil`. The corrected command in the same boot printed `load-start`
before `/usr/libexec/seputil --load /liter8-sep-firmware.img4`, then
the SSH connection closed without `load-return`. The initial SSH helper
retried after disconnect, so its final status 92 is not the load's
return value; the tracked helper now uses one SSH invocation for this
non-idempotent call. The exact number of load invocations before the
panic is not independently recorded. This post-run helper correction
passed host syntax inspection and has not been device-run.

Serialis was read directly from the file, not via computer use. The
immutable 7,543-byte segment at
`.ios2731/sep-research/sshrd-direct-sepi-24C101/fresh-sepi-state/serialis.load-retry.raw`
has SHA-256
`57b5ebf487a68fe4831073e7f43667db00718cc080f472e88d3120220a37936a`.
It reports `SEP ROM boot panic` in `kernel_task` and lacks `SEP/OS is alive`
and `0xfd`. The panic's AppleSEPManager section begins at runtime
`0xfffffff04ce702b0`; subtracting the `0x43cec000` slide and the
Mach-O file/VM base `0xfffffff007004000` maps the receive LR
`0xfffffff04ce91cb4` to exact restore-kernel raw `0x21a1cb4`.
At raw `0x21a1ca0..cb4`, manager+`0xdc` equals 4, then the receive path
passes manager+`0xe8` and the incoming word to raw `0x219a7a0`.
That reads the panic buffer at object+`0x1c0` and calls raw `0x21afbcc`;
its LR `0x21afc74` follows the call to raw `0x21c292c`, whose formatter
reaches `SEPROMPanicBuffer.cpp:71` at raw `0x21c29a0`. These bytes were
checked in the exact restore kernel extracted from the boot set and match
the corresponding AppleSEPManager call-site bytes in the earlier normal image.
At raw `0x21afc4c..c70`, the handler increments its received-word count
at buffer+`0x10`, compares it with the expected count at buffer+`0x08`,
and takes the formatter branch when equal. The observed LR `0x21afc74`
therefore records a completed ROM-panic-buffer receive, not only a
timeout with no mailbox input. The words themselves are preserved in
the private panic segment. This is a ROM-panic-buffer handling path, not
a seputil error return. The earlier `0x219e7a0` and `0x21c692c` targets
were transcription errors: the exact `BL` bytes at raw `0x21a1cb0`
(`bc e2 ff 97`) and `0x21afc70` (`2f 4b 00 94`) resolve to
`0x219a7a0` and `0x21c292c`. **Inference:** this freshly signed
restore-mode load fails before SEPOS can advertise `0xfd` or mark itself alive. It does
not prove the earlier normal-mode saved-ticket silence has the same
cause, because that earlier boot had no recorded ROM panic and its
runtime `sepi`/nonce pair was not captured.

The exact private panic segment was decoded with the public T8030 ROM
format and key using
[`decode_rom_panic.py`](../../research/sep-24c101-probes/sshrd-direct-sepi/decode_rom_panic.py).
The 392-byte encoded panic has an eight-byte seed followed by 384 encrypted
bytes. The checked decoder emits marker `0xff`, status `0xe5`, and six ROM
return offsets relative to `0x240000000`:
`0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80`; the remaining 40
qwords are zero. A wrong-key decode fails the shape guard, and reapplying
the keystream reproduces the encoded bytes. The private panic blob is
not committed.

The public Cebu B1 ROM, SHA-256
`e3b11f624e3382a203c1f781b889b407554668936c86b0e2d41d229976317a1b`,
has `BL 0x5ed8` at `0xa150`, matching return `0xa154`. Public A0,
SHA-256 `5ffcfb56f365994cf43b2da27a62b83cc71d4ad10893d9896599b64203f0d312`,
has no call there. **Revision inference:** the captured ROM path is B1;
the phone's ROM bytes were not dumped. In B1, `0x67b4..67bc` executes
`MOV W0,#0xe5; MOV X1,X19; BL 0x5088`; `0x5088` writes the panic
record and does not return. This explains the decoded `0x67c0` LR.

The `0xe5` branch requires nonzero `W23` at `0x6770`. Its value comes
from platform/config checks at `0x6138..6154`: `0x7c6c` and `0x7d48`
read cached MMIO-derived flags; otherwise `W23` is the inverse of
`0x8020`, which tests a ROM mode latch and another hardware predicate.
The latch is set through mailbox opcode 9 with nonzero data
(`0x9b7c..9ba0 -> 0x9c04 -> 0x7fa0`). The same path calls the ROM IMG4
parser at `0x60f0`. Its output byte at `SP+0x120` starts zero and can be
filled from an optional parsed field at `0x892c..8938`. The observed
`0xe5` takes the zero-byte arm at `0x6448..644c`, first pass through
`0x6620..6624`, and the nonzero-`W23` branch. A nonzero byte takes
`0x924c`, whose success path bypasses `0xe5`.

This identifies the **ROM branch that stopped the restore-mode boot**,
but not which cached flag, latch, or hardware predicate failed, or why
the parsed byte was zero. It is not a demonstrated ticket/nonce rejection.
The earlier normal-mode boot did not record this panic and still needs a
same-mode discriminator before this cause can be projected onto its
missing `0xfd` message. The public decoder and ROM provenance are linked
in the [direct-load research note](../../research/sep-24c101-probes/sshrd-direct-sepi/README.md).

After the operator returned the phone to pwnDFU, the unchanged 19-member
`.ios2731/Ramdisk` control boot completed. The private 249,519-byte
Serialis segment at
`.ios2731/sep-research/sshrd-direct-sepi-24C101/fresh-sepi-state/control-after-panic.serialis.snapshot.raw`
has SHA-256
`1295083dcbdc29aae46b5e0f306670306aeba2ab602cdf138426b2818f22d701`.
It contains `backboardd` and `lockdownd`, with no panic. No erase or
phone Data/Preboot write occurred in this diagnostic or recovery.

The sibling XS fork's documented `--with-sep` success is for d331pap/A12
on 22H390, using `sep-firmware.d331p.RELEASE.im4p`, not this n104ap/A13
24C101 image. Its normal boot source wraps stock BuildManifest `SEP` as
`rsep` and sends it with `rsepfirmware`; its provisioning source reads
the installed Preboot `sep-firmware.img4`, without a normal-boot rewrite
of `sepi`. Its default normal runbook uses a saved ticket and its optional
fresh-ticket path is code-supported. The fork's `boot-sep` plan and
`normal-sep` DeviceTree also differ from this restore-mode manual-load
test. The XS runbook/profile records a reported successful hardware boot,
but no tracked XS Serialis trace showing `SEP/OS is alive` or `0xfd`
was found. Consequently the fork does not establish a 24C101 root cause
or show that ticket freshness alone will fix this phone. See sibling
`untethered-xs-liter8/docs/runs/IPHONE11_6_22H390_RUNBOOK.md:10-63`,
`scripts/boot_artifacts.py:334-460`,
`scripts/device_boot.py:610-619`, and
`device/sshrd_provision.sh:614-637` for the bounded comparison.

Both repos' normal `boot-sep` plans stub `sepPanicCheck`, whereas this
SSHRD restore plan does not. That difference is not yet an explanation
for the missing earlier ROM panic: the new panic's direct state-4 receive
branch at raw `0x21a1cb0` remains present in the normal `boot-sep`
image. The separate `sepPanicCheck` timer stub masks a trace-count
check, as the earlier `didTimeout`/timer analysis above established.
Restoring that stub alone would be an indirect boot, so this run does
not treat it as a verified cause or next phone test.

### Fresh `sepi` on normal root: two direct manual-load boots

The first isolated normal-root probe changed only the exact 24C101
DeviceTree `/chosen/sepfw-load-at-boot` value from 1 to 0, signed the
full chain and `sepi` to live AP and SEP nonces before iBEC, and rechecked
both nonces after iBEC and before `bootx`. Its saved-ticket host bake
checked a 20-member set with `sepi` embedded in an extra ramdisk. Serialis
recorded `/chosen/sepfw-load-at-boot = 0x0` and `Skipping SEP firmware
load`. SSH confirmed boot args without `rd=md0` and normal sealed root
`/dev/disk1s1 on /`. The uploaded ramdisk did not appear as `/dev/md*` or
a mounted volume, so the embedded file was inaccessible; its upload also
caused some port logs to say `isBootedFromRamDisk(): YES`. The operator
approved a single Data-backed file under `/private/var/run`. The host
copied the fresh-signed 6,990,509-byte `sepi.img4`, verified phone-side
SHA-256 `d0086d38a0fd1f450e9a1cae73bd9d8997a784052ac76dc18dd5ec2abf918d64`,
then invoked stock `/usr/libexec/seputil --load` once. SSH printed
`load-start` but disconnected without `load-return`. A22 fired by design
with X0=`0x00ff00ff`, X8=`0xff`, at the manager's `0xff/0xff` mode-4
entry before the original state store. Its 10,113-byte private Serialis
segment has SHA-256
`ff5f1acc2eaa1bfdeb600e957d4cb9d03a4ce431907b73605b987482790bc014`.
This trap proves a SEP word reached the AP; it prevented the remaining
ROM-panic-buffer receive and cannot itself identify the ROM error.

The follow-up host guard extracted the earlier device-tested endpoint-poll
kernel IM4P and confirmed that it differs from the A22/A23 IM4P in exactly
14 bytes at the two trap sites. The new 19-member full chain used that
non-terminal kernel, the same skip-auto-load DeviceTree edit, fresh live
nonces, and **no extra ramdisk**. The first same-boot SSH helper attempt
stopped before copying/loading because it expected the prior Data file;
`/private/var/run` had no such file after the reboot. The helper was
corrected to create it when absent, and then verified the new phone-side
hash before exactly one stock `seputil --load`. Normal root and absence of
`rd=md0` were checked again. SSH printed `load-start` and disconnected
without `load-return`. The 11,667-byte private Serialis segment at
`.ios2731/sep-research/normal-ram-sepi-24C101/normal-clean-kernel-state/serialis.manual-load.raw`,
SHA-256
`4f565637613c9aaf5e6b432dea0f65af17e81b733371e3740f7e7664b55f2a1b`,
contains a full `SEP ROM boot panic` at `SEPROMPanicBuffer.cpp:71` and no
prior IMG4 ACK, alive, or `0xfd`. The SHA-guarded decoder returned
status `0xe5` and ROM return offsets
`0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80`, **identical** to the
restore SSHRD direct-load panic. This rules out restore mode and the
secondary ramdisk as necessary for `0xe5` in the manual-load path. It
does not establish which ROM `W23` subcheck failed, or transfer the cause
to the earlier flag-1 automatic-load run that reached IMG4 ACK.

After the operator returned the phone to pwnDFU, the unchanged 19-member
`.ios2731/Ramdisk` control was verified and booted. Its private
184,540-byte snapshot at
`.ios2731/sep-research/normal-ram-sepi-24C101/normal-clean-kernel-state/control-after-e5.serialis.snapshot.raw`,
SHA-256
`4b14867a24c024611bf9403684afe473b2371e4bf3bd3876eec64dff9b0b2a19`,
contains `backboardd`, `lockdownd`, and one `SEP accepted IMG4`, with no
panic in the captured segment. No erase or Preboot write occurred. The
operator-approved SSH cleanup check found the exact diagnostic Data file
already absent after this control reboot and made no device write. The
script and exact guard/replay details are in
[`normal-ram-sepi/README.md`](../../research/sep-24c101-probes/normal-ram-sepi/README.md).

### Slot-2 no-load result and kernel flag correction

The exact `seputil` static CLI contains `--slot`; the first host
interpretation that automatic loading defaults to slot 2 was incorrect.
All five inspected fresh/saved `sepi` IMG4s lack patches IM4R. Exact
`seputil` automatic loading takes its no-patches branch at
`0x1000036dc..36e8` and passes scalar `0xff` to selector 6. On the
manual path, a default `0xff` is forced to 2 only if
`IODeviceTree:/arm-io/sep/iop-sep-nub/Sandcat` exists. The checked
normal DeviceTrees have `Lynx` and `xART`, not `Sandcat`, so manual
default `0xff` is the stronger host inference. These are static branches,
not captured selector scalars from the phone.
The restore SSHRD DeviceTree also lacks `Sandcat`. Both call sites use
the shared selector-6 helper with four scalars `[IMG4 length,0,0,slot]`;
the exact manual default and original no-IM4R automatic path therefore
infer the same slot `0xff`. Differences left are the IMG4/ticket bytes,
timing/boot state, and iBoot/SEP initial mode.

A third operator-approved fresh-ticket normal-root boot used the clean
endpoint-poll kernel, skip-auto-load DeviceTree, and no extra ramdisk.
The same named Data file was absent after reboot; the new `sepi` was
copied, read-back hashed, and the exact CLI command
`/usr/libexec/seputil --slot 2 --load <named file>` was invoked once.
It returned 22 with `seputil: unrecognized option '--slot'` **before
any firmware load**. The 76,399-byte private serial segment
`.ios2731/sep-research/normal-ram-sepi-24C101/normal-slot2-state/serialis.manual-load.raw`,
SHA-256
`15d97f7e68db8b48d790690f02c53af729ee442cad1166b3b5838e96e94f47e8`,
contains no ROM panic. An SSH readback of the normal `/usr/libexec/seputil`
had SHA-256 `c48486343ab1cce24a46aff081b7da97b9f180ff16d275210d840bd1543c15ee`,
identical to the restore-ramdisk binary. Thus the host's second idea that
different seputil binaries caused the option discrepancy was wrong; the
active CLI parser gate remains unproved. This run did not test whether
slot 2 affects `0xe5`.

The control boot helper shell exited 1 after `bootx` because it assigned
the zsh read-only variable `status`. Its captured Liter8 host log shows
stage 6 `bootx` and `normal host commands finished`; the later
241,909-byte private control Serialis snapshot, SHA-256
`889a00266711bc0ca9e66c9aef9f9ea669aeaf5fe8a315a5a75516a420e72a4c`,
has `backboardd`, `lockdownd`, one IMG4 ACK, and no panic. The operator
approved a cleanup check of the exact diagnostic Data path, which was
already absent; no cleanup write ran.

Host kernel RE found an incoming SEP opcode-`0x0e` arm that reads
`sepfw-load-at-boot`: unslid `0xfffffff0091a23d0..23d8`, with
`CBZ W22` at `0xfffffff0091a243c` (raw `0x219e43c`) selecting a
flag-0 response. The host-only `CBZ`-to-`NOP` candidate changed exactly
that raw word and round-tripped, but was **not booted**: opcode `0x0e`
reachability in the failing runs is unobserved, and three further guards
can still take the flag-0 arm. More decisively, the earlier restore SSHRD
manual `0xe5` run's exact DeviceTree had `sepfw-load-at-boot=1`.
Therefore flag 0 is not necessary for the observed ROM error, and that
one-site candidate is not a justified SEP fix. The direct unresolved
test at this point was fresh-signed `sepi` on the original flag-1
automatic-load path. The later genuine `SEPFW` writer carrier ran that
comparison and captured its ROM result below.
A proposed stock `seputil --rom status` query on the verified control was
cancelled without execution after kernel RE showed selector 3 sends an
active mailbox RPC and returns Booter's cached status. It would not
independently measure post-ACK SEPOS execution or Discovery.

### Original IMG4 ACK is before ROM handoff

Focused Cebu B1 ROM call-path tracing found the `0xff/0x6a` sender:
`0x68bc BL 0x9e94`, then `0x9e9c..9ea8 -> 0x9a04` places opcode
`0x6a` on SEP endpoint `0xff`. This is the word logged by Booter as
`SEP accepted IMG4`. The same ROM path subsequently calls
`0x11e8` at `0x68f0`, `0x6bb8` at `0x6968`, and image setup `0x3438`
at `0x6b68`; the latter reaches `0x388c` and low-level handoff
`0x2c68`. **The ACK is before image handoff**, so the earlier ACK
did not prove SEPOS ran. `0x11e8` performs cache/control MMIO checks
with ROM panic codes `0xdf`/`0xe7`; `0x6bb8 -> 0xa668` copies parsed
descriptor fields, configures MMIO, and has waits and `0x22`/`0x3b`
panic paths. No direct IM4M/SEP-nonce comparison was identified in
these bounded post-ACK bodies. On its first non-reentrant entry, the
ROM panic writer sends header `0x00ff00ff` before its buffer; a reentrant
entry or stalled mailbox send need not expose that header. The word
would reach A22 if transported through the inspected normal manager
route. The original A22/A23 device run hit neither trap. That excludes
a captured ROM-panic header there,
but does not rule out a silent wait, failed handoff, or SEPOS startup
without AP-visible messages. Ticket staleness remains a hypothesis,
not a demonstrated post-ACK cause.

The disassembled input is the local 86,016-byte `AppleSEPROM-Cebu-B1`,
SHA-256 `e3b11f624e3382a203c1f781b889b407554668936c86b0e2d41d229976317a1b`.
Raw offset and instruction checks (`r2 -n -a arm -b 64`) are:

| ROM offset | Bytes | Instruction | What it establishes |
| --- | --- | --- | --- |
| `0x68bc` | `760d0094` | `bl 0x9e94` | ACK sender is called. |
| `0x9e9c` | `400d8052` | `mov w0, 0x6a` | Sender's opcode argument. |
| `0x9ea8` | `d7feff97` | `bl 0x9a04` | Message builder is called. |
| `0x9a24` | `e81f0032` | `mov w8, 0xff` | Builder sets endpoint `0xff`. |
| `0x68f0` | `3eeaff97` | `bl 0x11e8` | Later cache/control work. |
| `0x6968` | `94000094` | `bl 0x6bb8` | Later descriptor/MMIO work. |
| `0x6b68` | `34f2ff97` | `bl 0x3438` | Later image setup/handoff path. |

This is instruction and call-order evidence, not runtime proof that the
post-ACK callees returned in the original device boot.

One possible progress latch is **not ready for a device probe**:
`0xa6a0..a6a8` constructs SEP-side address `0x241100040`, and
`0xa760..a768` sets bit 0 after copying descriptor words. The exact
normal DeviceTree's AP `sep` node instead declares `reg` at
`0x42400000` (size `0x10000`). No AP mapping or unambiguous reset
semantics for `0x241100040` has been established. Reading an assumed
alias would give another indirect or unsafe result, not a post-ACK
execution proof.

### Rejected same-boot `rsepfirmware` descriptor alias

A host-only candidate proposed moving the `rsepfirmware` upload's 0x28-byte
`uStuff` descriptor into the `SEPFW` global after uploading fresh signed
`sepi`. The first offset check used standalone `iBoot.raw`; verification
against the **executed** `.ios2731/Ramdisk/iBEC.img4` IM4P payload
(SHA-256 `03ee9c27806341ec0f9ddbbc203ae4f6ea04f630ecc8d5ff65a737fe4760cbad`)
found the same callsite and globals. The `rsepfirmware` allowlist at
`0xca4e4..ca508` includes `sepi`; changing its `rsep` input type would
be unnecessary. At `0xcb56c` (bytes `2efcff97`), the handler calls
`0xca624`, which publishes the `uStuff` tuple at `0x287920`.

The alias is **rejected and unbooted**. The real `SEPFW` writer
`0xca2cc` itself calls `0xca624` at `0xca37c`, then independently
allocates/copies a second payload into the five-word descriptor at
`0x2878d0..2878f0` (`0xca49c..ca4a8`). Equal descriptor sizes do not
prove equivalent payloads. The real writer also requires 13 ABI
arguments, including provider context in `X4`-`X7` and five stack
arguments. The earlier claim that a missing live `X27` caused the
one-BL redirect to fail was wrong: `sub_cac70` sets `X27` itself at
raw `0xcbab0`. Recovery `bootx` still passes a property name where
that callee expects an on-disk file path. A one-call wrapper could falsely
declare a nonzero `SEPFW` payload with the wrong bytes and ownership. The
zero code span at `0xd1328..d17ff` does not resolve this ABI or data
flow gap. No code was patched and no phone action followed this idea.

### Genuine `SEPFW` writer carrier: four direct boots

The rejected descriptor alias above remains rejected. A different guarded
patch uses the **executed** 24C101 iBEC's real `rsepfirmware` success path.
At raw `0xcb3cc`, the handler obtains the upload tuple in
`X22,X19,X20,X21`; `0xcb430` parses IMG4 and `0xcb43c..cb440` loads
its four output words into `X22,X24,X25,X26`. `0xcb438` computes the
source end in `X23`. The type check at `0xcb480` precedes the call.
The patch changes the `BL sub_ca624` at `0xcb56c` from `2efcff97` to
`BL 0xd1328` (`6f170094`). A guarded 64-byte RX cave after a
non-fallthrough branch places that parsed tuple in `X0..X3`, sets
`W4='sepi'`, arranges the source and upload tuple in `X5..X7` plus
the five stack arguments, then tail-branches to the real writer
`0xca2cc`. The writer builds `uStuff` and independently allocates the
five-word `SEPFW` descriptor at `0x2878d0..2878f0`; its result returns
to the unchanged handler check at `0xcb570`. This is static ABI
evidence, not a direct runtime dump of descriptor bytes.

The tracked research source is
[`fresh_sepi_sepfw_writer_probe.py`](../../research/sep-24c101-probes/xs-fork-sep-lineage-24C101/fresh_sepi_sepfw_writer_probe.py).
Exact patched iBEC IM4P SHA-256:
`8091cf55b98be5149aced70b7741840a206999d750339e8783e5bc6ad74c8895`.
The signed image round-tripped and host disassembly resolved both branch
targets. The nonterminal kernel is the previously device-tested endpoint
poll image with exactly 14 A22/A23 bytes reversed. One diagnostic variant
changed its Booter raw `0x219a2a8` from `CBZ W23,+0x20` (`17010034`)
to `B +0x20` (`08000014`) to let ROM panic receipt finish after an
early send failure. Its IM4P SHA-256 is
`3e4ff9fbb3f6f1691feb50bae473ac484b5054adb73b2e0975aee457c45734c5`.
This error-path change is a probe, not a fix.

All four operator-directed boots used the same 24C101 n104ap phone,
private isolated boot sets, exact ECID/chip/pwnDFU guards, and no erase
or Preboot write. Fresh IMG4s were signed and round-tripped to the live
AP/SEP nonces, and both were rechecked after iBEC. Serialis was read
directly from its `capture.raw` file, starting at a recorded byte offset.
The immutable segments below are under private
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/fresh-sepi-sepfw-writer-host-preflight/`.

| Boot | Serialis bytes and SHA-256 | Device observation |
| --- | --- | --- |
| Fresh ticket, A22/A23 | `serialis.diagnostic.raw`: 45,153, `a2cb1313940e42ee77eb9b51f9e1c75bd776f6fbc27ba27ddf255c695da922f1` | `bootSEP` ran; A22 caught raw `0x00ff00ff` before IMG4 ACK. The designed trap prevented panic-buffer receipt. |
| Fresh ticket, nonterminal kernel | `serialis.clean.raw`: 46,959, `fac86e7b46a121165f98149004b0f86e18b6a46093e1ed8b73b905b065722e5a` | Booter panicked `SEP boot message send failed` after the `0xfe` send failed while manager state 4 was receiving a ROM panic. |
| Fresh ticket, Booter error continuation | `serialis.sendfail.raw`: 55,961, `557daac0d1f4620b31d0456eddec51e332cd169793b2fd923aae4d8ee1cea090` | Full `SEP ROM boot panic` decoded to **`0xe5`**, frames `0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80`; no IMG4 ACK, alive, or `0xfd`. This exactly matches both earlier fresh manual-load panics. |
| Saved ticket, same carrier and kernel | `serialis.saved.later.raw`: 206,964, `84d2559b1d2fc986645dd338981109ebdbf3cd2d4deec1e591e3db81359bb2ea` | Saved `BNCH` and `snon` both mismatched live AP/SEP nonce; both live values stayed stable after iBEC. Nevertheless ROM sent IMG4 ACK, userspace reached `backboardd`/`lockdownd`, then `Failed to initialize SEP` panicked. No ROM panic, alive, or `0xfd` was recorded. |

The saved run printed `saved: fresh sepi signed` because it reused the
generic signer's label. Its bytes used the saved IM4M; that label was
wrong. The signed manifest diff changes only `BNCH`, `snon`, `srvc`,
`srvn`, and signature; the image digest entries match. Apple's
[ticket field documentation](https://apple-docs.everest.mt/docs/private-cloud-compute/appendix_uniqtags/)
calls `srvn` a signing-service salt. No direct `srvc`/`srvn` test was
found in this ROM image-policy branch.

Decoded return `0x67c0` pins fresh `0xe5` to `0x67b4..67bc`, not
the separate `0xe5` site at `0x4e44..4e4c`. This proves policy
`W23=1` and result `W24=0` at `0x66e0 -> 0x6720 -> 0x6770 -> 0x67b4`.
`W24=0` arises either when parser flag `+0xc0` is clear (`0x65d4`,
`0x6620`), or when `0xb1e8` returns zero after it is set. In mode 2,
`0xb1e8` compares parsed `snon` with two ROM nonce sources at
`0x2214788` and `0x2214211`; other platform checks can fail too.
The saved ACK with the same carrier implies nonzero `W24` **if**
`W23` remained 1, but the saved live policy value was not captured.
The fresh `0xe5` is a confirmed image-policy failure; exact nonce
mismatch is a **candidate**, not a demonstrated root cause.

The saved-ticket post-ACK silence is reproduced with the genuine
carrier and still lacks a SEP execution-state measurement. The ACK
proves generic manifest validation returned success, but comes before
ROM setup and image handoff; it proves neither a live SEP nonce match
nor SEPOS execution. The pre-ACK `0xe5` and post-ACK silence are
separate failure stages and cannot be merged into one root-cause claim.

Further bounded host tracing places the ACK send at Cebu B1 ROM raw
`0x68bc`, followed by setup at `0x68f0` and `0x6968`, then image path
`0x6b68 -> 0x3438 -> 0x3aa4 -> 0x2c68`. That path programs
SEP-internal `0x241280000` registers. A possible progress bit at
`0x241100040` has no verified AP-visible mapping or reset semantics.
Booter's state byte `+0xb2=0x65` is set by the ACK itself; it is not
proof of SEPOS execution. A nonterminal AP kdebug event at clean kernel
raw `0x21a1c20..21a1c48` could record a received mailbox word, but
*no* event would still conflate ROM wait, failed image handoff, and
silent SEPOS. The A25v2 V4 outbox snapshot establishes only that no
word was pending at its ten-second sample. Another such boot would not
resolve this post-ACK state. The next direct discriminator needs a
SEP-side trace or a validated AP-visible boot-progress register.

After the saved-ticket diagnostic panic, the operator returned this
phone to usbliter8 pwnDFU. The unchanged active control manifest SHA-256
was `190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`;
all 19 member hashes and the exact target guard passed before upload.
`fw boot --work-dir .ios2731 --board n104ap --python .venv/bin/python3`
exited 0 after `bootx`. Direct Serialis capture from absolute byte
`12517938` produced the 237,033-byte private segment
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/saved-sepfw-control-after-panic/control.serialis.snapshot.raw`,
SHA-256 `d47819489b79a821d697708e0a8a702c39a95140aa11765586c71c62921da60e`.
It contains one `SEP accepted IMG4`, `backboardd`, and `lockdownd`, with
no `panic(` or `iBoot Panic` at that checkpoint. The phone was left in
the verified normal control boot. No erase or Preboot write ran.

### Reissued saved-nonce ticket: host comparison and ROM ACK timeout

The field shown as `nons` in earlier little-endian disassembly is the
big-endian IM4M FourCC **`snon`**: Cebu B1 ROM `0x8ce0..8e48` parses it
to output `+0x9c/+0x9d`. `0x11184` returns validation status in `W25`.
On success, `0x8728 -> 0x8780 -> 0x87c8` sets output `+0xc0=1`.
On failure, `0x9124` clears that flag at `0x914c`, and the caller's
`0x65d4 -> 0x6620` sets `W24=0`. Even with the flag set, the later
`0x66a8` call to `0xb1e8` can independently return zero from platform
or SEP-nonce checks. The captured fresh `0xe5` therefore does **not**
identify which of those two paths ran. `ipsw img4 im4m verify` passed
for both original saved and fresh tickets against the exact
BuildManifest; that host verifier does not model this ROM policy.

The tracked host-only
[`saved_nonce_tss_compare.py`](../../research/sep-24c101-probes/xs-fork-sep-lineage-24C101/saved_nonce_tss_compare.py)
requested a new Apple TSS ticket using the saved ticket's exact
`BNCH`/`snon` pair, the exact n104ap erase identity, and the same ECID,
without querying the phone. No nonce value was printed. The TSS reply
SHA-256 is `693725db6777014c2438162e3ebe4b91cadff683f46a25aaff267b7a1c8f8d00`.
Both nonce fields, all 47 image entries, certificate chain, and other
static fields equal the saved ticket. Only `srvc`, `srvn`, and signature
changed. The new `srvc` equals the earlier live-nonce fresh ticket's
value; `srvn` differs across the three requests. The private report and
ticket are under `.ios2731/sep-research/xs-fork-sep-lineage-24C101/saved-nonce-tss-comparison/`.
The first report code accidentally compared a nonexistent `certificates`
JSON key; its broader other-top-level comparison still covered the
certificate chain. The code and private report were corrected to check
the actual `certificate_chain` key explicitly, which also matched.

The guarded
[`reissued_saved_nonce_sepfw_probe.py`](../../research/sep-24c101-probes/xs-fork-sep-lineage-24C101/reissued_saved_nonce_sepfw_probe.py)
host-prepared all 16 signed IMG4 members, preserving the three raw
members, on the same real `SEPFW` writer carrier and nonterminal
Booter error-continuation kernel. The isolated 19-member manifest SHA-256
is `beac2c1c13a92418010d43bb1a3552fc170b1123edda6f906332e8c1c6897911`;
all member hashes and IMG4 roundtrips passed. Its patched iBEC IM4P
and kernel IM4P match the prior device-tested hashes
`8091cf55b98be5149aced70b7741840a206999d750339e8783e5bc6ad74c8895`
and `3e4ff9fbb3f6f1691feb50bae473ac484b5054adb73b2e0975aee457c45734c5`.
The operator supplied usbliter8 pwnDFU for one boot. The exact
`DFU/PWND/CPID 0x8030/BDID 4/ECID` guard and all prepared member
hashes passed. Both saved/reissued ticket nonces mismatched the live AP
and SEP nonces, which stayed stable after iBEC and before `bootx`.
`bootx` exited 0. Direct Serialis capture from absolute byte
`12791235` produced the 108,809-byte private segment
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/reissued-saved-nonce-sepfw-state/serialis.diagnostic.raw`,
SHA-256 `b4ed195a41bfb095a67d131e22533b216c62c386d911c4f3a898bf14351208c1`.
SEP status 1, TZ0 acceptance, status 2, and `SEP booting` occurred, as
in the earlier boot setup. There was no IMG4 ACK or ROM panic buffer.
The kernel logged `AppleSEP:WARNING: SEP ROM timeout - no response`
and panicked `SEP Boot Failure: ROM failed to ack Boot with:
0xe00002d6` at `AppleSEPBooter.cpp:572`. No alive or `0xfd` was
recorded. This is an **AP-observed ACK timeout**, not a decoded ROM
status or proof of a particular ROM branch. ROM silence could also
mean it stalled while reporting a failure.

After the operator returned the phone to pwnDFU, the unchanged verified
19-member `.ios2731/Ramdisk` control passed the target and member-hash
guards; `fw boot` exited 0. Direct Serialis capture from absolute byte
`12900044` produced the 219,527-byte private control segment
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/reissued-saved-nonce-sepfw-state/control-after-panic/control.serialis.snapshot.raw`,
SHA-256 `34c20471a7b9dd0d004ab2eb8ca7ecbb0082a386b10784d47cac6401c12f3209`.
It contains IMG4 ACK, `backboardd`, and `lockdownd`, and no panic at
that checkpoint. The phone was left in normal control boot. No erase
or Preboot write ran.

The original saved ticket ACK, fresh live-nonce `0xe5`, and reissued
saved-nonce ACK timeout are three observed outcomes, but the boots had
different live hardware nonce/state. The reissue does **not** isolate
`srvc`, `srvn`, signature, or nonce policy as the cause, and it does not
answer why the original post-ACK boot lacked alive or `0xfd`.

### Ticket signature and SEP image-mode checks: host only

The saved, fresh live-nonce, and reissued saved-nonce IM4Ms are each 9,520
bytes, with SHA-256 respectively
`e05bb67b6a89c4bc9f19ed13d3e68e2869135cb579b8e5d41ad790a3ea862f6d`,
`9916d997577928d6271c0fabcf9894f05f902ebf9f480bdddf3afdfe1d22ea9b`,
and `693725db6777014c2438162e3ebe4b91cadff683f46a25aaff267b7a1c8f8d00`.
Host ASN.1 parsing found five members in each: IA5String, INTEGER,
properties SET, 512-byte signature OCTET STRING, and certificate SEQUENCE.
For all three, RSA PKCS#1 v1.5 with SHA-384 verified the signature over
the **encoded properties SET** using the included certificate's public
key. This checks internal signature consistency. It does not establish
certificate trust, ROM policy acceptance, image execution, or nonce
agreement with the phone.

Exact clean-kernel raw disassembly resolves the firmware mode source for
both tested load routes. The `sepfw-loaded` constructor at
`0x21a138c..21a1398` passes `X1=0` to `0x218f268`, which stores that
value at firmware-object `+0xb8` (`0x218f2a4`). The selector-6 dispatch
at `0x219086c..21908a0` checks four scalars, sets `W3=0`, and calls
manager `0x21a2930`; that manager saves `X3` in `X22` at `0x21a2954`,
passes it to the firmware constructor at `0x21a2a2c`, and the constructor
stores `W22` at object `+0xb8` (`0x218f190`). These are raw payload
offsets; add `0x38` for IM4P file offsets.

Booter reads object `+0xb8` through `0x218f354` at `0x2199bd0` and
stages its low byte at `0x2199bd8..2199bdc`. It can also OR a separate
handshake value shifted four bits into that byte at `0x2199c48..c50`;
the final byte is copied into the opcode-6 packet at `0x219a150..a154`.
The final runtime packet byte was not captured. Cebu B1 ROM raw
`0x9c90..9ca4` accepts byte `0` as parser mode 1, which expects `sepi`
at `0x8694..869c`, or byte `1` as mode 2, which expects `rsep` at
`0x8688..869c`; other values take an error path. At `0xa130..a154`,
the ROM obtains one mode, calls its image path once, and panics if it
returns. There is no sequential mode-1-then-mode-2 parse in that call.
The earlier suggestion that a successful `sepi` ACK might be followed by
an automatic `rsep` parse was wrong. The tested fresh manual load's
`0xe5` and the saved carrier's ACK both got past this initial image-type
selection. A generic `sepi`/`rsep` mismatch is therefore not the
demonstrated cause of either outcome. The post-ACK SEPOS silence remains
unlocated.

### ROM handoff wait and guarded AP register read: host prepared

The exact Cebu B1 ROM's normal image path calls `0x388c` at raw
`0x37e0`, then `0x2c68` at `0x37f0`. In `0x2c68`, `0x2fb0` calls
`0x3108`; at `0x3200..320c`, the latter reads SEP address
`0x242400044`, ORs bit 16 (`0x10000`), and writes it back. At
`0x3278..3284`, it repeatedly reads `0x24240004c` and branches back
while bit 0 is clear, without a timeout. A subsequent path reaches
`WFI` at `0x32ec`. This is a concrete place where SEP could be silent
after the early IMG4 ACK, but its runtime PC has **not** been measured.
The optional parsed descriptor flag at `+0x69` may take one staging
pass at `0x3754`; that path rejoins the normal handoff. An earlier
description of that branch as another infinite loop was wrong.

The **actual A27 boot set** contains the control DeviceTree IMG4 SHA-256
`fac4066a75671c2a5b8295b3709f8dc3f32c01e1c047756c1629ce190aba4f50`.
Extracting its IM4P with `ipsw img4 extract --im4p` and parsing it with
`ipsw dtree --json` gives `/arm-io/sep reg` AP address `0x42400000`
with size `0x10000`. The ROM's `0x242400044/04c` map by
the AP/SEP address difference `0x200000000` to AP MMIO `+0x44/+0x4c`.
This alias is supported by an independent stock mailbox register:
ROM raw `0x9d90..9db4` polls SEP `0x24240410c` bit 17 and clean kernel
`AppleA7IOPV4` raw `0x12799d8..9f8` reads AP offset `+0x410c` bit 17.
The V4 provider obtains device-memory index 0 and maps it to
processor `+0x100` at raw `0x127b824..b85c`. Its stock MMIO reader
at `0x127a0e4..f0` reads `[map + W1]`. The V4 code also reads `+0x44`
and its inspected write changes only bit 4, preserving bit 16.

Tracked [`rom-handoff-register-probe/build.py`](../../research/sep-24c101-probes/sep-live-boundary-24C101/rom-handoff-register-probe/build.py)
prepared a research-only A27 variant of the device-tested A25v2
ten-second timer trap. Its V4-vtable and map guards remain; it drops the
prior lock read and uses read-only `LDR` at map `+0x44` and `+0x4c`.
At the unchanged `BRK #0xa26`, `W9`/`W10` hold those values and `W0`
holds `OUTBOX_CTRL` **only when `W1=0`**; guard failures trap without
these reads. The A27 raw SHA-256 is
`d775544a0119c9b588dfec1d464292ec2adda06f06d9b78ed255c3a7aa8e144f`.
Its 19-member isolated set is private at
`.ios2731/sep-research/sep-live-boundary-24C101/rom-handoff-register-probe/Ramdisk.A27.rom-handoff-read.host-preflight/`,
manifest SHA-256
`6bf462bf6d74c0d0295339ce5c7366f178b4c1d1cce00446d047d8b38c33650f`.
All members and the embedded saved IM4M passed host verification;
only 30 raw bytes inside the existing timer cave differ from A25v2.
**Not device-booted at this checkpoint.** A late snapshot with bit 16
set and bit 0 clear would support, but cannot prove, residence in that
wait: register reset, pulse, and latch behavior are unmeasured, and no
same-boot pre-ACK baseline has been captured. The probe writes no MMIO
and does not implement a fix.

### A27 device result: no handoff-start bit at ten seconds

The first A27 launch script used the isolated set as `--work-dir`.
Liter8 rejected it with `invalid fixture: no supported extracted IPSW`
**before any upload** because `fw boot` requires the `.ios2731` context
root and its `Ramdisk/` child. The host log is preserved privately as
`boot.host.log`. The tracked runner was corrected to clone the verified
diagnostic set into `.ios2731/Ramdisk`, preserve the control directory
under the private A27 work area, invoke `fw boot --work-dir .ios2731`,
and restore the control directory in `finally`. This was a host path
mistake, not a device result.

On the same operator-supplied usbliter8 pwnDFU transition, the corrected
runner passed exact CPID/BDID/ECID, both 19-member manifest checks, the
A27 raw hash, and the pinned Serialis-session check. `fw boot` exited 0
after `bootx`; the control directory was restored and reverified on the
host. Direct Serialis bytes from absolute offset `13176329` through
`13364211` form private `serialis.A27.snapshot.raw` (187,882 bytes,
SHA-256 `6c22d719f4a9049c982b737785956ba3e238858da434d36b31005e0a83d36655`).
It records `SEP booting`, one `SEP accepted IMG4`, and then the
designed `Break 0x0A26` at the ten-second timer. There is no A22/A23
trap, `SEP/OS is alive`, or normal `0xfd` route before it; 63
`no sks endpoint to send to` lines occurred.

The panic PC `0xfffffff04dbc5ae0` minus logged kernel slide
`0x44a28000` is unslid `0xfffffff0091a5ae0`, the unchanged BRK site.
The saved registers were `W0=0x00023301`, `W1=0` (valid V4 map),
`W2=0x65` (Booter ACK status), `W3=5` (manager state), `W4=2` (power),
**`W9=0` (MMIO `+0x44`) and `W10=0` (MMIO `+0x4c`)**. The outbox
pending mask `W0 & 0x00f00000` is zero. `X7` is stale in this variant;
the earlier A25v2 lock read was deliberately removed.

At this instant, ROM's handoff-start bit 16 was **clear** and its
wait-condition bit 0 was **clear**. Since ROM sets bit 16 before polling
bit 0, the pair weakens the hypothesis that it was continuously stuck
in the final `0x327c` loop with the bit latched. It does not exclude
that loop without measured reset/auto-clear semantics or a same-boot
baseline, and it does not locate the ROM PC. Earlier no-timeout waits
at `0x2fe4` and `0x30ec` read different SEP registers and remain
unmeasured. No register was written by A27 and no fix was applied.

After the designed panic, the operator returned the phone to pwnDFU.
The unchanged `.ios2731/Ramdisk` control passed the target and all
member-hash guards; `fw boot` exited 0. Direct Serialis bytes from
absolute offset `13364211` form the later private
`control.serialis.later.raw` segment (237,830 bytes, SHA-256
`8064d1cff62410e8df2052e60e7d70a85f783b69114b78ee305fc78665e19840`).
It contains an IMG4 ACK, `backboardd`, and `lockdownd`, with no panic
at that checkpoint. The phone was left in the verified normal control
boot. No erase or Preboot write ran.

### Fresh `0xe5` mode-1 policy comparison: host trace

For the separately observed fresh-ticket `0xe5`, the `sepi` mode-1 arm
of ROM policy `0xb1e8` enters raw `0xb2c8..b2f4`. When descriptor
flag `+0xba` is zero, `0x1d24 -> 0x1d68 -> 0x71c0` supplies a cached
48-byte SEP-side value. If descriptor `+0x38` and the cache-valid flag
are set, `0x9620 -> 0x5698` compares it with descriptor `+0x39`;
failure clears the policy result. Parser `0x89b4..89e8` fills that
48-byte descriptor field from validator state `+0x148`; the state is
filled through an indirect callback at `0x11240..11254`, whose exact
calculation has not been identified. The tickets alone cannot provide
the live SEP-side cached value. This is a **candidate** path to `0xe5`,
not a measured failing comparison. The earlier generic-validator and
other platform-policy alternatives remain open.

A bounded producer trace narrows that cached value: `0x1d68` lazily calls
`0x700c`, whose `0x7134..7174` record search invokes type-2 callback
`0x7634`. For a validated high tag `0x56` and payload flag 1,
`0x7700..772c` copies 48 bytes from record `+0x282`, and
`0x7760..7788` caches them with a validity byte. `0x71c0` retrieves
that cache. This is a hardware-record-derived value, not directly the
ticket's `snon`. Its semantic identity and the live compared bytes are
unknown, so the precise fresh-ticket `0xe5` predicate remains open.

The opposite side of this possible comparison is now traced to IM4M
input, not just an opaque validator state. `0x104c8..10528` identifies
the `IM4M`; `0x11168..1116c` saves its pointer and length in state
`+0x18/+0x20`. At `0x11240..11254`, an indirect callback read from
SEP RAM `0x2214198` receives that pointer/length and an output
buffer at state `+0x148`, with requested output length at most 48.
`0x10aa8` and `0x89b4..89e8` carry the output to descriptor `+0x39`.
The callback target and algorithm have not been identified. The
actual A27 on-disk DeviceTree's 48-byte `boot-manifest-hash` is all
zero; iBoot may populate it later, so that template is not the live
comparison value. Saved and fresh IM4Ms have identical image entries
and certificate chain, but their `BNCH`, `snon`, `srvc`, and `srvn`
fields differ. Their SHA-384 digests therefore differ, though the ROM
callback has **not** been proved to compute SHA-384 or to reject the
fresh ticket on this particular comparison. Do not patch ticket
policy from this host trace.

The exact executed iBEC raw image (SHA-256
`03ee9c27806341ec0f9ddbbc203ae4f6ea04f630ecc8d5ff65a737fe4760cbad`)
has a sole `boot-manifest-hash` string xref at `0x248e0..248e4`.
**Correction to the earlier call-path attribution:** its 48-byte
builder starts at `0x248d8`; `0x24924` gates the property path, and
`0x2493c -> 0x369e4` reads AP-side hardware
`0x23b0b8000+0x30` when control bit 4 is set (`0x369f8`), copying
12 32-bit words at `0x36a08..36a30`. `0x249a0..249c8` carries the
48 bytes into the property builder. At `0x249cc` the code starts the
next property, `trusted-boot-policy-measurement`. The call to the
`mov w0,#0; ret` stub at `0x65748` and the zero-fill fallback at
`0x24a08..24a20` belong to **that later property**, not
`boot-manifest-hash`. The prior zero-hash inference from this stub was
wrong. A separate iBEC path at `0x65a40..65a54` conditionally passes
RAM buffer `0x27e990` to `0x36a4c`, which writes 48 bytes to the same
AP hardware `+0x30` block and sets control bit 4. Its runtime execution
is not established. A bounded producer trace found that `0x211cc..211e8`
asks `0x117060` for 0x30 bytes from an Image4 validation context into
`[SP+0x244, SP+0x274)`; `0x21a68..21a7c -> 0x654a4` copies those
bytes to RAM `0x27e990` and sets global `0x27e850` bit 26.
`0x659b0..65a54` tests that bit and passes the buffer to `0x36a4c`;
the clear-bit arm passes null, zeroing the AP hardware 48 bytes and
clearing control bit 4. `0x65288 -> 0x654a4` can also seed this RAM
buffer from the prior AP hardware value. These are static producer and
read paths. Which Image4 supplied the validation context, which arm
executed in the fresh boot, and whether SEP's separate type-2 record
mirrors this AP record remain unproved. Selected executed-image instructions:

```text
0x211e0  mov  w2, #0x30          ; Image4 validator output length
0x211e4  bl   0x117060           ; output into stack buffer
0x21a7c  bl   0x654a4            ; cache the 48 bytes in iBEC RAM
0x654d0  orr  x8, x9, #0x4000000 ; mark RAM buffer valid
0x65a34  tbnz x8, #26, 0x65a40  ; select buffer for hardware writer
0x65a54  bl   0x36a4c            ; publish AP hardware record
0x369f8  tbnz w9, #4, 0x36a04   ; read-side validity check
0x36a18  ldr  w11, [x9], #4      ; 12 four-byte reads
0x36a24  str  w11, [x0, x10]
```

The stock 24C101 n104ap iBEC IM4P extracted to 2,565,768 raw bytes (SHA-256
`721514f40032af8dd9938b47dd395516d3e234ff8715b1ffb06c79ded4e00caa`);
its `0x65748..4c` and `0x248d8..248e8` are byte-identical to the
executed iBEC. Only 69 raw bytes differ overall. The iBEC branch and
its AP hardware source are instruction facts; whether this builder
executed during the failing recovery `bootx` or whether that AP register
matches SEP's separate type-2 controller record is unproved. The
on-disk DeviceTree zero value is only a template. This trace does not
establish the fresh `0xe5` predicate.

### A28 earlier ROM wait predicates: host prepared

The A27 snapshot showed no bit 16 at SEP `0x242400044` ten seconds
after the ACK, so the earlier no-timeout waits deserve a direct check.
Cebu B1 ROM `0x2dd8 -> 0x2fb4` reads bit 29 from
`0x24104001c/020`; when set, `0x2e7c -> 0x2fcc` waits at
`0x2fe4..2fec` for **exact** word `0xa050c030` at SEP
`0x23d2bc004`. Both arms converge at `0x2f48 -> 0x3000`, which
waits at `0x30ec..30f4` for bit 30 at SEP `0x23d2bc010`.
Only after that does `0x2fb0 -> 0x3108` set the later `+0x44`
bit 16 and enter the `+0x4c` bit-0 wait. Separately, the post-ACK
descriptor path `0x6bb8 -> 0xa668 -> 0xb860` waits at
`0xb870..b878` for bit 0 to clear at SEP `0x241500004`. Neither
the earlier waits nor this descriptor wait has a measured ROM PC.

**Address-map correction:** the previous host note said no AP
DeviceTree range covered the earlier `0x23d2bc004/010` wait
registers. The **actual A27 DeviceTree** does cover their candidate
`-0x200000000` AP aliases `0x3d2bc004/010`: `/arm-io/pmgr` has
`0x3d200000/0x100000`, `/arm-io/apcie` has
`0x3d2bc000/0x1000`, and `/arm-io/sochot0` has
`0x3d2bc000/0x4000`. These are declared AP ranges; the
same-offset SEP/AP alias is inferred from the independently checked
SEP mailbox alias, not measured for these two registers. The A28
device result below refutes using this candidate alias for an AP read.
No DeviceTree range was found for candidate AP `0x41500004`, so A28
does not read the separate `0xb860` wait.

The exact A27 kernel's unslid `0xfffffff00a3aadf4..ae00` is
`mov w2,#7; mov w3,#3; mov w4,#0; b 0xfffffff00a3a3b88`.
The latter's argument and page-rounding flow matches XNU's
[`ml_io_map(phys,size)` wrapper](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/machine_routines.c),
which passes I/O cache mode, default protection, and `false` to
`io_map`. This is a source-equivalent identification, not a symbol
recovered from the stripped 24C101 kernel.

Tracked [`rom-early-wait-register-probe/build.py`](../../research/sep-24c101-probes/sep-live-boundary-24C101/rom-early-wait-register-probe/build.py)
patches exactly 40 bytes in the device-tested A27 timer cave while
retaining the exact V4 class guard and `BRK #0xa26`. It maps AP
`0x3d2bc000` for `0x4000` bytes, reads only `+0x4` and `+0x10`,
and traps. The preimage, `ml_io_map` wrapper bytes, DeviceTree
SHA-256, and all 19 boot members are guarded. The disassembled call
at `0xfffffff0091a5ac4` reaches `0xfffffff00a3aadf4`; `W9`
and `W10` hold the reads **only when `W1=0`**. `W1=1/2` means
the inherited processor/class guard failed; `W1=3` means mapping
returned null. `W3` is reloaded after a successful map, while
`W0/W2/W4` can be clobbered by the call. The map is not unmapped
because the next instruction is the terminal trap. This diagnostic
may itself stop before the trap if the physical read faults; it
cannot prove the ROM PC or reset/latch behavior from one late sample.
At this host-preparation checkpoint no MMIO write, production resolver
change, or device boot had run.

The private host-preflight set is
`.ios2731/sep-research/sep-live-boundary-24C101/rom-early-wait-register-probe/Ramdisk.A28.rom-early-wait-read.host-preflight/`.
Its 19-member manifest SHA-256 is
`313def59776c6c9c1b6a29d4caeebbbed149c347a444f00822d4145b45bcb939`;
the raw kernel SHA-256 is
`54b834ebb8f27d160b8563260d1ff316c41fcdff58c3ee383914c70c3dfb3cbf`.
The IM4P roundtrip, embedded saved ticket, exact branch target,
control manifest, and 38 changed raw bytes confined to the 40-byte
cave passed focused host checks. The target-gated one-shot runner is
[`boot.py`](../../research/sep-24c101-probes/sep-live-boundary-24C101/rom-early-wait-register-probe/boot.py).

### A28 device result: candidate AP alias bus-errors on first read

After the operator supplied usbliter8 pwnDFU, the guarded A28 runner
verified the exact CPID/BDID/ECID, both 19-member sets, raw kernel hash,
and pinned Serialis session. `fw boot` exited 0 after `bootx`, and its
`finally` restored the verified `.ios2731/Ramdisk` **on the host**;
that host exit does not imply a successful device boot. The diagnostic
segment starts at Serialis absolute offset `13631909`. Private
`serialis.A28.snapshot.raw` is 186,355 bytes, ending at `13818264`,
SHA-256 `40cc5eecbfa4bd7e7cdc67dc2253677227fc3ff0b17b9eaa027264d30bb7413f`.

The direct serial contains one `SEP accepted IMG4`, no
`SEP/OS is alive`, and 62 `no sks endpoint to send to` lines before
`AppleSEPTraceBuffer finished boot timer setting periodic poll to 500000`.
At the first A28 MMIO load the kernel panicked:

```text
LLC Bus error from cpu0: FAR=0x3d2bc004
LLC_ERR_STS/ADR/INF=0x11000ffc00000080/0x1804003d2bc004/0x40001
addr=0x3d2bc004 cmd=0x18(acc_cifl2c_cmd_rd_ld)
```

The panic backtrace's `LR=0xfffffff0382d5ad0` minus the recorded
**KernelCache** slide `0x2f130000` equals unslid
`0xfffffff0091a5ad0`, the injected first `ldr w9,[x0,#4]`.
`BRK #0xa26` did not fire. Thus the page map returned a usable VA,
but the physical read at the *candidate* AP alias faulted before either
word could be collected. DeviceTree `reg` membership did **not** prove
this AP read was legal; the earlier alias correction was a mapping
observation, not runtime accessibility. The specific reason for the bus
error (wrong alias, power/permission gating, or another hardware rule)
is unproved. A28 gives no ROM wait predicate or ROM PC, so it does not
explain the missing `0xfd` or establish a fix. Do not repeat this
alias read as a diagnostic without new address/access evidence.

After the operator returned the phone to usbliter8 pwnDFU, the
unchanged control manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`
and all 19 member hashes passed the exact target guard before upload and
were rechecked afterward. `fw boot` exited 0. Direct Serialis bytes
from offset `13818264` to `14039536` form private
`control.serialis.after-a28.snapshot.raw` (221,272 bytes,
SHA-256 `0fce2d18b8720d5405afab75d1489d06e22eb274e99ecb00c8589dfed81397cf`).
It contains one IMG4 ACK, `backboardd`, and `lockdownd`, with no panic
at that checkpoint. The phone was left in the verified normal control
boot; no erase or Preboot write ran.

A later reply to an older recovery handoff arrived after this control
boot. A fresh read-only `irecovery -q` found the same ECID/chip/board
actually back in usbliter8 pwnDFU, so the unchanged verified control
was booted once more. The target and 19 artifact hashes passed before
and after upload; `fw boot` exited 0. The direct Serialis segment from
offset `14085938` to `14310132` is private
`control.serialis.after-delayed-handoff.snapshot.raw` (224,194 bytes,
SHA-256 `7a864386ca5d64e3b0cab54231015694cd4bae1a4cbfc623e168557ee2a9a8f2`).
It records an IMG4 ACK, `backboardd`, and `lockdownd`, with no panic
at that checkpoint. The phone was again left in normal control boot.

### Earlier post-ACK ROM command wait: host trace

The Cebu B1 ROM's post-ACK descriptor path reaches `0xa7a8`, which
calls `0xb73c` with command `2`. At `0xb760..b780`, that helper writes
`2` to SEP `0x241500008`, reads SEP `0x241500004`, ORs bit 0, and
stores it. `0xa7b0` then calls `0xb860`, whose `0xb870..b878`
`WFE` loop waits without a timeout for the bit to clear. Only after
that does `0xb880` read low-byte completion status from SEP
`0x24150000c`; status 0 returns and statuses 1–3 take panic paths.
This command wait precedes the later `0x3438 -> 0x2c68` image-handoff
waits that A28 attempted to inspect. No ROM-side clear among direct
`0x4150` register references was identified, but a hardware clear is
only an inference. No live bit value or ROM PC has been captured, so
this is a **candidate** explanation for absent SEPOS alive/`0xfd`,
not the established root cause. The exact A27 DeviceTree has no
`reg` window covering candidate AP aliases `0x41500004` or
`0x41100040`; no safe AP read for this handshake is verified.

The call ordering is more specific than a conditional probe: the ACK
path calls `0x6bb8` at `0x6968`; `0x6bb8` calls `0xa668` at `0x6bfc`.
At `0xa6dc..a710`, descriptor-derived flag/bit checks choose one of
two 32-byte inputs, but **both** converge at `0xa714` and then reach
the command-2 wait on `0xa668`'s nonpanic path. The preceding checks
can panic with `0x22` at `0xa6d4..a6d8` or `0x3b` at
`0xa794..a798`. Thus the ACK alone does not prove the wait was entered
in our boot; `0x11e8`, these checks, or other intervening calls may
stop progress first. A bounded scan of the local A27 boot artifacts
found no direct construction of `0x241500004`; it cannot exclude an
indirect construction or hardware completion. Do not turn this
mandatory static path into a claimed runtime root cause.

### Post-A28 host correction: iBEC patch and SEP progress limits

An exact stock-versus-executed 24C101 n104ap iBEC raw comparison found
69 changed bytes in four ranges. The only eight-byte code change is
`0x2367c..0x23683`: stock `B.NE 0x2375c; MOV X0,X20` becomes
`NOP; MOV X0,#0`. `0x23674` loads a saved stack value and
`0x23678 -> 0x237e4` compares it with the global at `0x289fa0`.
Therefore the removed branch is a **stack-canary mismatch branch**;
forcing `X0=0` also changes the parser's returned status. The
[`IBSSValidateResolver`](../../Sources/Liter8Core/Resolvers/iBoot/IBSSValidateResolver.swift)
description of this branch as an ASN.1 validation-failure branch is
imprecise. This correction identifies what the patch changes, not a
measured cause of the missing SEP messages. The other changes redirect
the boot-argument pointer and install its string.

The same stock iBEC contains `boot-ios-diagnostics` at raw `0x138d70`.
Its builder checks an internal byte at `0x287ab0` through `0xe7d54`
and conditionally publishes that property at `0x23de0..0x23e0c`.
One flag setter call at `0x2366c` is guarded by a parsed byte equal
to one (`0x23660..0x23668`); the other direct calls are `0xb14`,
`0xb8c`, and `0x38b0`. These getter, setter, builder, and guard
instructions are byte-identical in stock and executed iBEC. The
eight-byte parser patch does not unconditionally set the flag. Its
live value and any connection to the SEP post-ACK silence are unproved.
The earlier on-disk `/product/boot-ios-diagnostics` difference is a
separate DeviceTree fact.

The type-2 record supplying the candidate 48-byte policy value is
read through a SEP-side controller, not embedded in the extracted ROM:
`0x700c -> 0x6fbc -> 0x8284` initializes registers at SEP
`0x241480014/018/01c`; `0x8230 -> 0x82d8` reads through
`0x241480000/004/014`. The record scan and 48-byte copy are at
`0x700c -> 0x7634`. These are instruction paths. Neither the record
contents nor the callback output compared with it were captured, so
the precise fresh-ticket `0xe5` predicate remains unproved.

Address correction: ROM `0x86cc` is `ADRP X3,0x2214000`, `0x86d0`
adds `0x198`, and `0x86e0` passes that table to the validator.
`0x11204` loads the first callback through the table and `0x11250`
calls it. **Address-basis correction:** `0x2214198` is what raw-offset
disassembly with image base zero prints. At the ROM's runtime base
`0x240000000`, the table address is `0x242214198`. ROM startup
`0x3b74 -> 0x3c60` copies the aligned ROM template at raw
`0x14000..0x14200` to RAM `0x242214000..0x242214200`; raw
`0x14198` contains the first callback pointer `0x240011c4c`. Thus
the earlier `0x242214198` was not a second table or a transcription
error; it was the runtime address of this copied table. Runtime
overwriting has not been measured.

For the saved-ticket post-ACK path, stock `AppleA7IOPV4` maps the
DeviceTree SEP window `0x42400000..0x4240ffff` as memory index zero
(`0x127b824..0x127b85c`) and reads offsets from that mapped base
(`0x127a0e8..0x127a0f0`). The ROM command-2 busy register at SEP
`0x241500004` has no verified AP-readable alias in that window.
The later `+0x44` bit 16 can show progress if set, but A27's zero
sample cannot locate the ROM without its reset/latch semantics.
A28's first read of another inferred alias bus-faulted. Neither
the command-2 wait nor a later handoff wait has been observed as the
ROM's live PC. No guarded production SEP fix follows from these
host traces, and no phone action was taken in this host pass.

### Stock-chain A/B considered, not booted

The XS fork and this checkout both upload the BuildManifest `SEP` image
as `rsep` through recovery `rsepfirmware` after DeviceTree; the fork
supplies no missing host upload stage. A stock 24C101 iBEC/kernel/DT
boot with a **fresh** ticket would still use the stock `rsepfirmware`
route, which publishes `uStuff`, not `SEPFW`. The earlier fresh-ticket
boot reached a measured `seputil` ENOENT because its ticket-hash
Preboot SEP file was absent. Without adding that file, a fresh stock
boot is unlikely to reach the post-ACK question. A **saved** ticket
has an existing Preboot file but measured live AP and SEP nonces
differed. Whether unpatched stock iBEC would reject it, and at what
stage, is unknown; the patched parser return alone does not prove a
stock nonce-policy outcome. Stock iBEC also lacks the `serial=3`
boot-argument edit, so UART visibility is uncertain. This A/B would
not be a decisive next boot under the current no-Preboot-write setup.
It was only evaluated on the host; no boot set or phone state changed.

### Post-ACK ROM writes and AP trace-source check: host only

Kuna on the same SHA-guarded Cebu B1 ROM shows that `0xa668` calls
`0xb5a8` and `0xb5fc` at entry, again before copying 32 bytes to SEP
`0x241100060..07c`, and again before the command-2 wait. The exact
`0xb5a8..b5c4` stores four caller-supplied 32-bit words to SEP MMIO
`0x241280008`, `0x241280318`, `0x24128031c`, and `0x241280004`;
`0xb5fc..b60c` writes `1` to `0x241280000`. The arguments differ at
the three `0xa668` call sites. These are ROM instruction facts, not a
decoded trace format or a measured boot stage. The nonpanic `0xa668`
path still reaches `0xa7a8` command 2, `0xa7b0` busy-bit wait, and
`0xa7b4` completion-status check. No live ROM PC or command register
value was obtained.

The clean kernel's `AppleSEPTraceBuffer::initWithOwner` at raw
`0x218363c` requests the `TRAC` shared-memory entry. Its setup at
`0x2183920` maps the buffer and computes 64-byte records after a
`0xc0`-byte header; its poll at `0x2183e04` checks the SEP-written
header and record count before emitting records. The A27/A28
`AppleSEPTraceBuffer finished boot timer...` line only records AP timer
setup. Neither serial segment contains a decoded `TRAC` record, and
no ROM instruction was found linking the `0x241280000` writes to this
shared-memory ring.

The separate `_setupCPUTrace` path at clean kernel raw `0x21a3610`
finds a `CPUT` shared-memory header, requires at least 16 bytes and a
nonzero requested size, allocates trace memory, then writes its physical
address and size into the header at `0x21a36d8..36dc`. `_allocateShm`
reads `sep-cputrace-size` into manager `+0xa8` at
`0x21a39bc..39d8` and checks page alignment at
`0x21a39dc..39f8`; its callers at `0x21a2bd8..2c28` and
`0x21a2cb4..2ccc` pass the debugger-allow result. A27 and A28 both
logged `CPUTrace; pa=0x0, size=0x0`. **Correction:** this proves
`_setupCPUTrace` ran, so its caller's debugger gate passed; the
executed boot arguments lacked `sep-cputrace-size`, consistent with
the zero allocation. It does not prove that debugging was denied.
The ROM bytes have no literal `CPUT` or `TUPC`, and no ROM writer or
ROM-PC trace format has been established. Merely adding this boot
argument would test AP allocation, not locate the silent ROM wait.

The exact A27 DeviceTree maps the AP SEP register window
`0x42400000..0x4240ffff`; a recursive scan found no `reg` range
containing the inferred AP counterpart `0x41280000` of the ROM's
`0x241280000` block. The earlier A28 read of a different inferred
alias bus-faulted. The MMIO words are not a validated AP progress
source. No phone action or new boot set followed this host trace.

### Fresh `0xe5` policy-enable input: ROM hardware flags

The `0x67b4` `0xe5` branch requires `W23=1` after `W24=0`.
`W23` is computed at `0x6138..6154`: it is 1 when either
`sub_7c6c()` or `sub_7d48()` returns a set bit, otherwise it is
`sub_8020() ^ 1`. These helpers read SEP RAM flags
`0x2214722`, `0x2214720`, and `0x221472a`. ROM initialization at
`0x79c8..7a08` sets `0x2214720` from the low 16 bits of hardware
`0x23d2e8000` (`0xc2e9` versus `0x32b3`); `0x7a34..7a98`
sets `0x2214722` from whether hardware `0x23d2bc404` equals
`0xa050c030`. `0x7fa0..7fd4` can set `0x221472a` from other
hardware-status helpers. The fresh panic proves `W23=1` in that run,
but the saved-ticket ACK run did not capture these flags. The policy
enable is therefore not directly selected by `BNCH`, `snon`, `srvc`,
or `srvn` at this branch. Their influence on `W24` remains open; this
trace does not identify the failed fresh-ticket predicate or the
saved-ticket post-ACK stall.

### Fresh `0xe5` W24 validator: bounded host trace

At Cebu B1 ROM raw `0xb214..b21c`, `sub_b1e8` initializes `W19`
from descriptor byte `+0x38`. If descriptor flag `+0xb2` is set,
`0xb230..b240` compares byte `+0xb3` with `sub_7d1c()` and ANDs the
result into `W19`; flag `+0xb4` similarly gates a `+0xb5` versus
`sub_7d78()` comparison at `0xb244..b260`. The exact saved and fresh
diagnostic IM4M decodes contain no `PEOR`, `SECE`, or `AMNM` tags. The
parser paths at `0x8ddc..8dfc` and `0x8fc8..8fe8` set the optional
descriptor flags when those tags are parsed, so the tag checks are not
a demonstrated explanation for these two runs. This is a static
inference; the live descriptor flags were not dumped.

The mode-1 arm at `0xb2c8..b2f4` **skips this comparison** if
descriptor `+0xba` is nonzero. Parser `0x8ff0..900c` sets that flag
only for a nonzero `AMNM` value; neither inspected ticket contains
`AMNM`. With `+0xba=0`, the arm requires a valid cached 48-byte
record returned by `sub_1d24` and descriptor `+0x38` set before
`sub_9620` compares that record with descriptor bytes `+0x39..+0x68`.
At `0x89b4..89e8`, the parser sets `+0x38`
and copies 48 bytes into `+0x39` after a successful validation path.
At `0x9628..964c`, `sub_9620` panics with `0x79` if either operand's
`+0x30` validity byte is zero. The observed `0xe5` therefore cannot be
that validity panic. If the comparison ran, a nonzero result from
`0x5698` caused the mode-1 failure; parser `+0xc0` clear or earlier
`sub_b1e8` gates remain possible instead.
At `0x1124c..11254`, the validator invokes an indirect callback with
`BLR X8` and branches on its return. The callback table's initial
target and the 48-byte output algorithm are now identified below;
the live output and other comparison operand were not captured. The
exact failed `W24` predicate in the fresh `0xe5` boot is still
unproved. None of these pre-ACK checks identifies where the
saved-ticket run stops after its IMG4 ACK.

### Correction: copied ROM callback computes a 48-byte SHA-384 digest

ROM startup `0x3b74 -> 0x3c60..3ca4` copies 0x200 bytes from ROM raw
`0x14000` to SEP RAM runtime `0x242214000`. The validator passes
runtime `0x242214198` at `0x86cc..86e0`. Its first pointer comes from
ROM raw `0x14198` and is `0x240011c4c`. At `0x11204`, the validator
loads that pointer; at `0x1122c..11250`, it passes the parser's input
pointer and length, a 48-byte output buffer, length `0x30`, and the
table to that callback. The parser reached this call after checking
the `IM4M` tag at `0x104c8`. These are static addresses and ABI, not a
dump of the runtime buffer.

The callback at raw `0x11c4c..11cbc` checks the 48-byte output
configuration, then calls `0xce1c` with the input pointer, length, and
output. `0xce1c` initializes and finalizes a hash context and emits
48 bytes; its initialization data includes the SHA-384 IV at ROM raw
`0x123f8`. This identifies the algorithm as SHA-384 for the
parser-provided manifest byte span. The parser table at raw
`0x12930..0x1298f` assigns output `+0x20` to the context-0 IM4M
wrapper with flags `0x1`; unlike the IM4P entry's flags `0x8`, this
entry does not request the wrapper header. The generic parser's
`0x10070..0x1008c` branch therefore stores the wrapper's **content**
pointer and length. `0x1113c..1116c` carries that pair to validator
state `+0x18/+0x20`, which the callback hashes. The content is the
complete DER-encoded IM4M object, consistent with the saved and fresh
Preboot paths being SHA-384 of their respective IM4M files. This is
static ABI and parser evidence, not a readback of the live hash. A
read-only host DER walk of the verified control `SEP.img4` found one
context-0 wrapper whose 9,520-byte content equals
`.ios2731/apticket.im4m` byte for byte; the SHA-384 digests match.

ROM `0xb2e8..b2f4` compares that digest with the cached 48-byte type-2
controller record using
`0x9620 -> 0x5698` (zero on equality). The controller value and the
fresh boot's live validity flags remain unmeasured. A public
[A18 Image4 analysis](https://amarioguy.github.io/2025/10/20/iboot_image4_validator.html)
describes a previous-manifest-hash hardware check; applying that name
to this T8030 record remains an inference. The exact executed iBSS and
iBEC each have the same `boot-manifest-hash` DeviceTree builder. As
corrected above, that builder reads a 48-byte value from AP-side
`0x23b0b8000+0x30` when a control bit is set. The previously associated
zero-result stub at raw `0x65748` belongs to the following
`trusted-boot-policy-measurement` property. A bounded iBEC code scan
found no direct construction of the **separate SEP** controller address
`0x241480000` or presumed AP alias `0x41480000`. The AP hardware value
is not evidence of the SEP type-2 record's producer or live contents.
The on-disk DeviceTree zero template is not a live readback; the later
normal-control readback below measured a nonzero saved digest. The ROM
callback identification still does not prove why fresh `0xe5` occurred
or locate the saved-ticket post-ACK stall.

The archived `.ios2731/Ramdisk/iBoot.raw` is byte-for-byte the stock
iBEC raw image (SHA-256
`721514f40032af8dd9938b47dd395516d3e234ff8715b1ffb06c79ded4e00caa`),
not a distinct normal-iBoot implementation in this boot set. Its
`0x23ab4..24b00` builder and later trusted-policy stub are identical to
the executed iBEC. It supplies no alternate manifest-hash producer.
The pre-iBEC fresh-ticket runner uploads raw `iBSS.raw` first and mints
the ticket only afterward; its 16 re-signed IMG4 members do not include
that raw first stage. This is a manifest-continuity confounder, **not**
proof that the first stage set the ROM's type-2 record or caused `0xe5`.

### Direct saved-carrier `SEPFW` descriptor and opcode-6 mode capture

The user put the 24C101 n104ap phone in usbliter8 pwnDFU for one
saved-ticket, genuine-`SEPFW`-writer diagnostic. The isolated tracked
probe is
[`sepfw_descriptor_mode_probe.py`](../../research/sep-24c101-probes/xs-fork-sep-lineage-24C101/sepfw_descriptor_mode_probe.py)
with its
[`iBEC hook`](../../research/sep-24c101-probes/xs-fork-sep-lineage-24C101/sepfw_descriptor_mode_hook.S).
Its private build record and Serialis segment are under
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/descriptor-mode-24C101/`.
The hook branches from the real writer's successful five-word store at
iBEC raw `0xca4ac` to unused RX `0xd1380`, prints through returning
formatter `0xac3d4`, preserves the signed LR and original SP, restores
`W0=0`, and branches to the original writer epilogue. The kernel patch
replaces only raw `0x219a178..17c` with
`LDRB W8,[SP,#0x43]; BRK #0xa29`, after the final opcode-6 byte is
assembled and **before** the send. The exact source hashes, old bytes,
zero cave, signing roundtrip, and boot-set manifest passed host preflight.

**Runtime observation:** Serialis printed one writer line with the five
words, in the writer's `X23,X24,X25,X26,X9` order:

```text
L8SEPFW fffffc01130d8000 fffffc01130d8000 fffffc01150d8000 000000019c167cc8 00000000006aaaad
```

The fifth word `0x6aaaad` is **6,990,509 bytes**, exactly the uploaded
`SEPPreload.img4` length in this run. The first-to-third address span is
`0x2000000` bytes. Thus the earlier conditional **zero-size** explanation
for a successful genuine-writer carrier is disproved here. A bounded
consumer trace also found coherent sizing: iBEC raw `0xc9db0 -> 0xcba5c`
copies the 0x28-byte tuple to `0x2ba04`; `0x2baa4..ac` rounds the
captured fifth word up to `0x6ac000` for allocation, while
`0x2bb20..4c -> 0xcbf80` uses the exact `0x6aaaad` byte count for
the copy. At `0x2bb54..70`, the `SEPFW` DeviceTree property builder
receives the destination address and **rounded** length. The fourth
word is an opaque allocator/provider field; its different address
range alone is not an ABI error. This is an instruction-level size
trace, not a runtime payload hash or kernel copy verification. The kernel
reached the targeted `#0xa29` trap at unslid raw `0x219a17c`; its saved
`X19` firmware object was nonnull and `X8=0`. `X8` is the byte just read
from the pending packet's `[SP+0x43]`, so the final opcode-6 mode byte
was `0x00` in this run. The Cebu B1 ROM's static `0x9c90..9ca4`
dispatch maps byte zero to mode 1, the `sepi` parse. The conditional
handshake nibble did not change this packet byte. This confirms the AP
handoff inputs at the writer and packet-assembly boundaries, **not**
the SEP ROM's receipt or execution of the packet: the deliberate trap
stopped this boot before that send. The earlier untrapped saved-carrier
run supplied the `SEP accepted IMG4` ACK and later silence, so the
post-ACK stall still has no measured ROM PC or Boot Monitor progress.

One host-analysis correction matters for future probes: the automatic
kernel firmware object's `+0xb0` points to a C++ object used by
`_copyInData` (`0x218f50c..56c`), not to this raw five-word tuple.
Reading five qwords from that pointer would mislabel object metadata
as a descriptor. The actual tuple capture came from the iBEC writer.
The first assembler attempt emitted a Mach-O container where raw cave
bytes were expected; the host layout guard rejected it before boot.
The corrected ELF extraction passed preflight, and the rejected host
object was retained privately as `descriptor-hook.failed-macho.*`.

The diagnostic ended in its planned `#0xa29` panic. After the user's
pwnDFU transition, the verified 19-member `.ios2731/Ramdisk` control
manifest and each artifact hash passed before upload. The control
`fw boot` exited zero; its private Serialis userspace snapshot has
`BSD root:` and userspace activity with no `panic(cpu` in that captured
segment. No erase or Preboot write occurred. The next saved-route
discriminator is a **validated post-ACK SEP progress source or ROM PC**;
repeating an AP-side mode or descriptor probe would not locate the
missing SEPOS alive/`0xfd` event. The separate fresh-ticket `0xe5`
failure still requires its own mode-1 policy predicate evidence.

### Normal-boot IORegistry query limit and lockdown manifest readback

After the verified control boot, the user disconnected the other phone
and authorized repeated use of the existing normal-boot SSH path. A
target-scoped USB lookup matched the saved ECID and identified the
connected device as `iPhone12,1`; the normal-boot SSH login succeeded.
The device image has no `ioreg` command, so the host queried the same
device through `idevicediagnostics ioreg IODeviceTree`. Its 137,695-byte
plist is saved privately as `descriptor-mode-24C101/live-dt.ioreg.raw`.
It contains a `chosen` node, but that node has only tree metadata
(`children`, `className`, `inheritance`, `name`, `regEntry`, `state`),
not the `boot-manifest-hash` property. The separate
`idevicediagnostics ioregentry chosen` query returned no data; even its
documented example entry `AppleARMPMUCharger` returned no data. The
target-specific SSH forward was then closed. No device file or registry
value was changed.

The separate target-scoped lockdown query
`ideviceinfo -u <target> -k BootManifestHash` **did** return 64 base64
characters decoding to 48 bytes. At the time of the query, exactly one
USB device was attached; it reported `iPhone12,1`, `24C101`, and a
`UniqueChipID` equal to the saved ticket's `ECID`. The decoded bytes
matched SHA-384 of `.ios2731/apticket.im4m` exactly. They differed
from SHA-384 of the earlier fresh pre-iBEC ticket, the older fresh
SEP-only ticket, and the reissued saved-nonce ticket. The query printed
only lengths and match/mismatch results, not ticket, nonce, or device
identifiers. No boot or device write was needed.

The user separately approved one temporary executable for a direct
`IODeviceTree:/chosen` read. The tracked
[`chosen_manifest_readback.c`](../../research/sep-24c101-probes/xs-fork-sep-lineage-24C101/chosen_manifest_readback.c)
calls `IORegistryEntryFromPath`, then
`IORegistryEntryCreateCFProperty("boot-manifest-hash")`, checks for
48 bytes of `CFData`, and emits only those bytes to host-captured stdout.
The 51,008-byte arm64 executable was built and ad-hoc signed on the host;
its SHA-256 is
`28807fb31ce829577b4043f2b2174340909eef20e54aa50c580d22a0baa754b9`.
The first SSH preflight used a new forward port and stopped on the saved
host-key check **before upload**. A preflight on the previously known
port succeeded. On the exact ECID/model/build target, the host uploaded
the binary to `/private/var/run/liter8-chosen-manifest-readback`, ran it
once, and verified removal of that exact file. The program exited 0,
emitted exactly 48 bytes, and had empty stderr. No reboot or SEP command
ran. Private stdout, stderr, and comparison evidence are under
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/chosen-manifest-readback-preflight/`.

**Direct runtime observation:** live `/chosen/boot-manifest-hash` was
nonzero and byte-equal to both the lockdown `BootManifestHash` and
SHA-384 of the saved IM4M. It differed from the three tested fresh or
reissued ticket digests. A fresh read of the private
`descriptor-mode-24C101/control.serialis.snapshot-userspace.raw`
(246,230 bytes) counted one `SEP accepted IMG4`, no
`SEP/OS is alive`, and no `0xfd`; `backboardd` and `lockdownd` appear.
This refutes the proposed **zero live DeviceTree hash** explanation for
this saved-ticket control boot's post-ACK silence, despite its zero
on-disk DeviceTree placeholder. The earlier attribution of iBEC's
zero-result branch to this property was wrong; it serves the next
trusted-policy property. The readback is **not**
the SEP controller's type-2 record, and it is from the current control
boot, not the patched saved-ticket diagnostic or earlier fresh `0xe5`
boot. The fresh policy predicate and saved post-ACK SEP-side wait remain
unlocated.

### Post-ACK `DGST` command-2 input: bounded ROM trace

Further host-only tracing of the same Cebu B1 ROM narrowed the first
known silent wait after the `0x68bc` IMG4 ACK. The following `0x11e8`
control/MMIO check uses SEP RAM flag `0x242214202`, helpers
`0x1034/0x1000/0xf64`, and SEP register `0x241040020`; its traced
branches return or panic with `0xdf`/`0xe7`. There is no silent loop or
manifest/nonce parse in that bounded body. At `0x6964..6968`, ROM passes
its earlier `0xb1e8` policy result in `X1` to `0x6bb8`. The saved ACK
proves the `0xe5` arm was avoided, but does **not** give the saved `X1`
value.

Parser `0x8f08..8f58` recognizes `DGST`, requires length `0x30` via
`0x91e4`, sets descriptor `+0x6a=1`, copies 48 digest bytes to
`+0x6b..+0x9a`, and marks validity at `+0x9b`. `0x6bb8` carries that
field, validity and descriptor flag `+0xbc` to `0xa668`. Its
`0xa6dc..a714` arm selects the first 32 `DGST` bytes only if validity
is nonzero, `X1` is nonzero, and flag `+0xbc` bit 0 is clear; otherwise
it supplies 32 zero bytes. A host decode of the saved and fresh IM4Ms
found their `sepi` `DGST` fields both 48 bytes and byte-identical;
the live selected arm and descriptor validity remain unmeasured. ROM
writes the chosen 32 bytes to SEP
`0x241100060..07c`, sets bit 0 at `0x241100040`, then at
`0xa7a8..a7b4` starts command 2 and waits inside `0xb860` for the
busy bit at SEP `0x241500004` to clear before checking completion
`+0xc`. That no-timeout command-2 wait is a **candidate** location for
the saved post-ACK silence. The ROM PC, selected `DGST`/zero arm, and
busy bit were not captured. A28's guessed AP alias bus-faulted; no
validated AP read of `0x241500004` exists. No post-ACK `snon` or IM4M
SHA-384 comparison appeared in these bounded bodies, which does not
exclude later checks. No device action or fix followed this trace.

A focused host cross-check confirmed that `0xb760..b780` starts command 2
and `0xb870..b878` waits with `WFE` for the busy bit to clear. This is a
static nonpanic path: the earlier ACK does not prove entry into that loop.
The exact A27 DeviceTree declares the AP SEP window at
`0x42400000..0x4240ffff`, but no range for the proposed AP alias
`0x41500004`; an earlier inferred-alias read bus-faulted. Existing V4
outbox and AP trace captures contain no decoded ROM PC. Repeating those
boots would not measure this candidate wait. A validated SEP-side busy-bit
read or decoded ROM progress trace is the missing discriminator.

### Corrected-DeviceTree boot declined on live nonce mismatch; control recovered

The operator then supplied the same `24C101` n104ap phone in usbliter8
pwnDFU. A read-only `irecovery -q` guard matched DFU mode, `PWND`, CPID
`0x8030`, BDID `0x04`, and the saved ticket's ECID. **Both** live nonce
comparisons failed: the 32-byte AP `NONC` and 20-byte SEP `SNON` each
differed from the saved ticket. No nonce or ECID bytes were printed in the
run record. The isolated
`.ios2731/sep-research/Ramdisk.A22-A23.correct-normal-sep.unbooted/`
set still carries that saved ticket. Booting it now would confound the
DeviceTree change with two stale nonces, so the proposed A/B **did not run**.
The earlier fresh post-iBEC corrected-DeviceTree boot remains a separate
pre-kernel `Device Tree image not valid` result, not evidence about this
unbooted saved-ticket set.

An initial host-only control preflight assumed `profileID` was `n104ap`;
the manifest actually names the exact profile
`iphone12,1-n104ap-24C101`. That preflight stopped before boot or creating
the run record. The corrected preflight checked all 19 unchanged active
`.ios2731/Ramdisk` members and manifest SHA-256
`190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e`.
The operator-directed
`.build/release/liter8 fw boot --work-dir .ios2731 --board n104ap --python .venv/bin/python3`
then exited 0. Its stdout SHA-256 is
`51d73ddfd2e244534c3d08febc594c39d5a322d1201de07c3be4eee7efba356e`;
stderr was empty. Serialis was read directly from its raw capture file
starting at byte `14864215`, not through computer use. The saved 240,327-byte
snapshot has SHA-256
`2eb5e6be1aff2e863fdc774d68bc9fa4da4178984d969b372aa35bb7b52dfba5`:
one `SEP booting`, one `SEP accepted IMG4`, one `BSD root:`, userspace
`backboardd` and `lockdownd`, and no `SEP/OS is alive`, `0xfd`, `panic(cpu`,
or `iBoot Panic` in that captured segment. A subsequent normal-mode
lockdown check reported `iPhone12,1`, iOS `27.3.1`, build `24C101`.
The private `start.json`, `observation.json`, boot output, and Serialis
snapshot are under
`.ios2731/sep-research/xs-fork-sep-lineage-24C101/control-after-manifest-readback/`.
No diagnostic boot or SEP patch was exercised in this handoff. The
saved-ticket post-ACK stall still needs a direct SEP progress or ROM PC
measurement; the candidate command-2 busy wait above has not been observed
at runtime.
