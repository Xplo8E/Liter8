# 24C101 AKS start-call discriminator

Target: iPhone 11 (`iPhone12,1`, `n104ap`), iOS 27.3.1 `24C101`.
For the current conclusion and active boot-set state, see
[the research checkpoint](SEP_24C101_CURRENT_STATE.md).
Status: chronological device and host evidence through the unbooted A1E
diagnostic; native SEP remains unverified.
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
