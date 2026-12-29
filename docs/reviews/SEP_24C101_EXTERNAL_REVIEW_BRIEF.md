# Native SEP on iPhone 11 `24C101`: external review brief

This is a shareable technical summary for a reviewer. It covers the
`research/sep-iphone11` work on `iPhone12,1` / `n104ap` / T8030 (A13),
iOS 27.3.1 build `24C101`, and compares it with the sibling XS fork's
reported `iPhone11,6` / `d331pap` / T8020 (A12), iOS 18.7.12 build
`22H390` result. It contains no ticket material, nonce or ECID values,
private serial bytes, or extracted Apple firmware. The [current state](../runs/SEP_24C101_CURRENT_STATE.md)
and [detailed run record](../runs/SEP_24C101_START_SKIP.md) are the
evidence ledger; this brief does not supersede them.
Source links below use this Liter8 checkout and the sibling
`untethered-xs-liter8` checkout. Their configured remotes are
`Xplo8E/Liter8` and `teppyboy/Liter8`, respectively; the commit IDs
and tracked paths also identify the relevant source when the sibling
directory is unavailable.

## Goal and present answer

The goal is to boot **real SEPOS** on this A13 phone, receive its
`SEP/OS is alive` event and normal `0xfd` Discovery advertisement,
publish the `sep-endpoint,sks` service, and let the unmodified
`AKSUserClient::start` call return. Only then should the opt-in
handle-zero AKS compatibility shim, stock `ctkd`, a positive SEP bag,
and real key operations be assessed. The desired fix is the smallest
exact-build, guarded change supported by a measured cause.

**Current answer:** native A13 SEP has not worked in a recorded boot.
The AP-side kernel and DeviceTree plan from the XS fork has been ported,
and the `rsep` upload step already exists in both trees. On this phone,
Booter can report `SEP accepted IMG4`, yet there is no recorded
`SEP/OS is alive` or normally routed `0xfd` before the SEP panic.
The stock AKS start call blocks in the presence of the missing SKS
endpoint. The exact SEP-side point where the saved-ticket boot stops
**after the ACK is unproved**. Host ROM tracing identifies a no-timeout
command-2 busy-bit wait at `0xa7a8 -> 0xb860` as a concrete candidate;
its live ROM PC and busy bit were not captured. No production SEP fix
is justified yet.
The verified SEP-less `.ios2731/Ramdisk` control boots normally; the
phone was left in that control state after the latest recorded
diagnostic recovery. A later approved read-only normal-boot IORegistry
lookup used one temporary executable, which was removed; it did not
reboot or issue a SEP command. Its live `/chosen/boot-manifest-hash`
matched the saved IM4M digest, so a zero live hash cannot explain the
control boot's missing readiness messages.

The normal route and the research carrier supply **different IMG4s** to
the ROM. On the normal route the host uploads `rsep` to iBEC, while
`seputil` later auto-loads `sepi` from Preboot. The separate guarded
research carrier uploads `sepi` through iBEC's real `SEPFW` writer.
Both saved-ticket routes have produced an ACK without SEPOS readiness.
The relevant boundary is:

```text
normal:   host rsep -> iBEC; Preboot sepi -> Booter -> ROM
research: host sepi -> guarded iBEC SEPFW writer -> Booter -> ROM

saved-ticket result on both routes:
  IMG4 ACK                         observed
  ROM setup and image handoff       exact live position unmeasured
  SEPOS alive and 0xfd Discovery    not observed
  sep-endpoint,sks publication      not observed
  stock AKS client start return     blocked without endpoint
```

The ACK is sent by the Cebu B1 ROM path at raw `0x68bc` **before** later
setup calls at `0x68f0`, `0x6968`, and `0x6b68`. It establishes receipt
and early validation, not SEPOS execution. The B1 revision is inferred
from decoded panic return offsets matching the public B1 image; the
phone's ROM bytes were not dumped. [Instruction trace and limit](../runs/SEP_24C101_START_SKIP.md#original-img4-ack-is-before-rom-handoff).

## What the XS fork implements and what its result establishes

The fork's main SEP changes entered in `0df67c5` (kernel and
DeviceTree selection) and `63ffb61` (stock `ctkd`, SEP bag and
finalization). [Exact commit diff guide](FORK_SEP_CODE_DIFF.md).

| Layer | XS fork `d331pap` / `22H390` | This A13 checkout / observation |
| --- | --- | --- |
| Kernel plan | Opt-in `boot-sep` retains real `AKSUserClient::start`. Its `externalMethod` shim synthesizes only handle-zero selectors 7, 17 and 35; other calls pass through. It also retains SEP silence and credential-manager compatibility records. | The same plan concept is ported to the exact `24C101` kernel. Its guarded resolution is host evidence; device runs below show the start call blocks. [Fork diff](FORK_SEP_CODE_DIFF.md#2-0df67c5-replaces-the-aks-part-of-the-kernel-boot-plan), [A13 plan](../../Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L102). |
| DeviceTree | `normal-sep` keeps the unencrypted/ephemeral storage settings and omits `/product/boot-ios-diagnostics`. | The initial A21/A22/A23 research sets retained the SEP-less control DeviceTree. The corrected-DT fresh trial stopped at iBEC validation. A separate pre-iBEC fresh retry used the **original** A22/A23 DT and stopped at Preboot ENOENT. No corrected-DT boot has tested early SEP messages. [Fork diff](FORK_SEP_CODE_DIFF.md#3-0df67c5-selects-a-different-devicetree-and-host-plan), [A13 ledger](../runs/SEP_24C101_START_SKIP.md#full-post-ibec-fresh-ticket-plus-normal-sep-devicetree-iboot-rejected-dt). |
| SEP transport | Signs BuildManifest `SEP` as `rsep` and sends `SEP.img4` with `rsepfirmware` after DeviceTree. | The current host upload is the same. The XS commits add no missing SEP upload stage. [XS sender](../../../untethered-xs-liter8/scripts/device_boot.py#L615), [A13 sender](../../scripts/device_boot.py#L171). |
| Userland after a live SEP | Restores stock `ctkd`, redirects `TKLocalSEPKey` in that process to a persistent positive-handle SEP bag, and adds activation/iCloud compatibility shims. | These are downstream of SEPOS and the SKS endpoint. Current A13 provisioning still has the SEP-less `ctkd` patch; no native key operation has passed. [Fork diff](FORK_SEP_CODE_DIFF.md#4-63ffb61-restores-stock-ctkd-then-adds-a-real-sep-bag), [A13 gap](SEP_24C101_USERLAND_GAPS.md). |
| Hardware evidence | The fork README and runbook **report** live SEP on A12 XS Max `d331pap` / `22H390`. | That is a different SoC, firmware, boot chain and SEP ROM policy. The fork's userspace-reboot runbook says the first complete `d331pap` run was not written up as a per-operation record; no raw XS `0xfd`/alive trace was found in tracked material. The A12 report cannot establish A13 execution. [XS README](../../../untethered-xs-liter8/README.md#L25), [runbook evidence limit](../../../untethered-xs-liter8/docs/runs/UNTETHERED_RUNBOOK.md#L194). |

The fork's optional `--fresh-ticket` workflow is not the demonstrated
cause of its A12 success. It signs iBEC before upload and can re-mint
unsent members after iBEC, but its later nonce check compares APNonce
only. The XS report does not include an end-to-end trace showing that
the optional fresh-ticket route, a particular SEP nonce, or Preboot
lookup worked on A13. [XS pre-iBEC nonce query](../../../untethered-xs-liter8/scripts/device_boot.py#L438),
[XS post-iBEC AP-only check](../../../untethered-xs-liter8/scripts/device_boot.py#L583),
[A13 both-nonce retry](../runs/SEP_24C101_START_SKIP.md#pre-ibec-fresh-ticket-boot-new-ticket-hash-preboot-path-lacks-sep-file).

## Measured A13 blocker: AKS waits for an endpoint that never appears

The stock AKS call is `BLRAA X8,X16` at clean kernel raw `0x214d960`.
Entry trap A14 fired; the calibrated immediately-after-call A13 trap
fired on the NOP control but not with the stock call over a 136-second
observation. A separate callsite preflight found lock contention, but
did not establish the stock caller's sleeping PC or owner stack.

Static call-path and ABI analysis places the provider action under
`IOCommandGate::runAction` / `closeGate`. A terminal A20 boot trapped at
raw `0x2176d30`, the instruction that would pass `X1=-1` to the
`sep-endpoint,sks` matching-service wait. Its PID 0 stack maps through
the AKS wrapper `0x21438a8`, `runAction` `0x39761a8`, provider action
`0x2147c4c -> 0x2147c68`, lazy endpoint accessor `0x2148cfc`, and the
wait helper. The helper runs while the provider gate action is active;
its own recursive-lock release does not establish that the provider
gate was released. This **strongly explains the initial AP stall**.
A20 replaces the wait-entry instruction, so the exact sleeping PC of
the unmodified start call remains unobserved. [A20 stack and pre-image](../runs/SEP_24C101_START_SKIP.md#a20-direct-owner-action-stack-at-the-lazy-sks-wait).

Changing only the unlimited endpoint wait to a bounded poll let the
retained stock call return and let the AP reach SpringBoard. It did not
create an endpoint: repeated `no sks endpoint to send to` failures
ended in `Failed to initialize SEP`. The poll is a **diagnostic**, not
a native-SEP fix. The `boot-sep` plan retains the SEP boot-timeout
silence resolver, which can hide a failed-ready report but cannot
produce an advertisement. [Controlled results](../runs/SEP_24C101_CURRENT_STATE.md#controlled-results).

Discovery trap A21 did not fire on the expected name advertisement.
Earlier mailbox-routing traps A22/A23 did not fire for a normal
`0xfd` route or `0xff/0xff` mode-4 switch. The same boots recorded the
IMG4 ACK and then missing-SKS failures. These negative traps constrain
the inspected route; they do **not** prove that SEPOS never sent any
word through another or blocked transport path. The separate
`SEP/OS is alive` milestone was absent. [A21 and A22/A23 device results](../runs/SEP_24C101_START_SKIP.md#a22a23-device-boot-no-mailbox-routing-trap-before-sep-panic).

## Distinct blockers and corrections found while trying to reach SEPOS

| Path or idea | Observation | Conclusion and limit |
| --- | --- | --- |
| Saved-ticket `sepi` with a genuine iBEC `SEPFW` writer carrier | ROM sent IMG4 ACK, then the AP reached userspace and panicked on missing SKS. No ROM panic, alive, or `0xfd` was captured. The saved AP and SEP nonces differed from live values. | This reproduces the **post-ACK silence** even with a real `SEPFW` descriptor writer. An ACK does not prove nonce agreement or firmware execution. [Carrier A/B](../runs/SEP_24C101_START_SKIP.md#genuine-sepfw-writer-carrier-four-direct-boots). |
| Direct saved-carrier descriptor and opcode-6 capture | iBEC's genuine writer printed its five words: `fffffc01130d8000`, `fffffc01130d8000`, `fffffc01150d8000`, `000000019c167cc8`, `00000000006aaaad`. The final size equals the uploaded 6,990,509-byte `sepi` IMG4; iBEC uses that exact count for copying and rounds to `0x6ac000` for DeviceTree publication. A terminal kernel trap after packet assembly found a nonnull firmware object and mode byte `0x00`. | The writer did not leave a zero-size descriptor, its size flow is coherent, and the conditional handshake did not change the pending packet from ROM mode 1 in this run. The trap deliberately occurred **before send**, so this boot cannot locate the separate post-ACK stall. [Direct capture](../runs/SEP_24C101_START_SKIP.md#direct-saved-carrier-sepfw-descriptor-and-opcode-6-mode-capture). |
| Fresh, live-nonce `sepi`, manually loaded or through the genuine carrier | ROM panic buffer decoded status `0xe5`, return offsets `0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80`; no ACK. Both restore and normal-mode manual loads reproduced it; the genuine carrier did too. | A **different, pre-ACK** image-policy failure. At B1 raw `0x67b4`, captured state implies policy enable `W23=1`, result `W24=0`; parser failure and later policy rejection remain separate possibilities. Exact failed predicate, including any nonce or manifest comparison, is unproved. [ROM panic and branch](../runs/SEP_24C101_START_SKIP.md#genuine-sepfw-writer-carrier-four-direct-boots). |
| Fresh-signed IMG4 set through normal `seputil` auto-load | Raw iBSS was uploaded first; the remaining 16 IMG4 members were signed to a fresh ticket. iBEC and kernel started, then `seputil` opened a Preboot path named by SHA-384 of that IM4M and received ENOENT for `sep-firmware.img4`. A later read-only check found the saved-ticket directory contains the exact 24C101 `sepi` IMG4, while the fresh directory is absent. | The early ENOENT is explained, but this boot never tested the post-ACK silence. Generic iBoot `firmware` upload and a one-call preload redirect did not make `sepfw-loaded` visible to the kernel. Blindly copying the saved file would mismatch the fresh ticket. Whether the raw iBSS stage affects later manifest-continuity state is unproved. [Preboot result](../runs/SEP_24C101_START_SKIP.md#pre-ibec-fresh-ticket-boot-new-ticket-hash-preboot-path-lacks-sep-file), [read-only lineage](../runs/SEP_24C101_START_SKIP.md#read-only-preboot-lineage-check-saved-path-is-already-exact-24c101). |
| Fresh ticket for uploaded `rsep` alone | AP and SEP nonces were checked stable around the upload; `SEP.img4` was re-signed. A22/A23 still saw no normal `0xfd`, and the missing-SKS panic followed. | A stale signature on the uploaded `rsep` **alone** does not explain that boot. The separate Preboot `sepi` and the rest of the chain were not refreshed. [A22/A23 fresh SEP](../runs/SEP_24C101_START_SKIP.md#fresh-sep-ticket-on-the-original-a22a23-route-probe-device-tested). |
| Corrected `normal-sep` DeviceTree | The fresh post-iBEC set carrying the corrected DT was rejected as `Device Tree image not valid`. The subsequent pre-iBEC fresh retry used the original DT and reached the kernel, then stopped at the missing Preboot file. | No corrected-DT run reached a clean test of whether removing `boot-ios-diagnostics` changes early SEP discovery. No direct kernel string read of that property was found. [DT rejection](../runs/SEP_24C101_START_SKIP.md#full-post-ibec-fresh-ticket-plus-normal-sep-devicetree-iboot-rejected-dt), [original-DT retry](../runs/SEP_24C101_START_SKIP.md#pre-ibec-fresh-ticket-boot-new-ticket-hash-preboot-path-lacks-sep-file). |
| Reissued ticket with the saved nonce pair | Apple issued a different IM4M with the same nonce pair and image entries. The diagnostic later timed out before IMG4 ACK. | This does not isolate ticket salt/signature or SEP policy: live hardware nonce/state differed between boots. [Comparison](../runs/SEP_24C101_START_SKIP.md#reissued-saved-nonce-ticket-host-comparison-and-rom-ack-timeout). |
| Post-ACK status probes | A27 found SEP mailbox `+0x44=0`, `+0x4c=0` and no pending outbox at ten seconds; Booter ACK state was `0x65`. A28's first read of a guessed earlier AP alias caused an LLC bus-error panic. A synchronous receive logger had separately panicked in interrupt-disabled context before IMG4 acceptance. | No ROM PC or exact wait was obtained. A clear late handoff bit does not identify an earlier wait without reset/latch semantics. A guessed MMIO alias is unsafe, and synchronous serial logging cannot run in that callback. [A27](../runs/SEP_24C101_START_SKIP.md#a27-device-result-no-handoff-start-bit-at-ten-seconds), [A28](../runs/SEP_24C101_START_SKIP.md#a28-device-result-candidate-ap-alias-bus-errors-on-first-read). |

Further host reverse engineering found a concrete **candidate**, not
the measured post-ACK cause: B1 ROM `0x6968 -> 0x6bb8 -> 0xa668`
reaches a command-2 operation at `0xa7a8` on its nonpanic path.
`0xb73c` sets bit 0 at SEP `0x241500004`, and `0xb860` waits with
`WFE` until hardware clears it; `0xb880` then checks completion
status at `0x24150000c`. Earlier checks and other waits can stop the
path, and no live ROM PC or safe AP-visible alias for this register
has been established. The A28 bus error is why no new read should
be based on arithmetic aliasing alone. [Instruction and address trace](../runs/SEP_24C101_START_SKIP.md#earlier-post-ack-rom-command-wait-host-trace).

For fresh `0xe5`, the B1 validator's copied callback at raw `0x11c4c`
computes SHA-384 over the complete DER IM4M inside IMG4. One mode-1
arm can compare that 48-byte digest with a type-2 record read from
SEP-side controller `0x241480000`. The record's live bytes, producer,
validity, and role in the observed `W24=0` have not been measured.
The archived `iBoot.raw` is byte-for-byte stock iBEC and supplies no
alternate manifest-hash producer. This comparison cannot yet explain
fresh `0xe5`, much less the **saved-ticket post-ACK** silence.
[ABI, SHA-384 and limits](../runs/SEP_24C101_START_SKIP.md#correction-copied-rom-callback-computes-a-48-byte-sha-384-digest).

Two corrected leads should not be repeated. The executed iBEC patch
at raw `0x2367c..0x23683` replaces a **stack-canary mismatch branch**
and forces the parser return to zero; the old resolver description
called it an ASN.1 validation-failure branch. Its effect on SEP
handoff is unmeasured. A manual `seputil --slot 2 --load` trial did
not load firmware: normal iOS `seputil` rejected `--slot` as an
unrecognized option before any SEP command. [iBEC correction](../runs/SEP_24C101_START_SKIP.md#post-a28-host-correction-ibec-patch-and-sep-progress-limits),
[slot trial](../runs/SEP_24C101_START_SKIP.md#slot-2-no-load-result-and-kernel-flag-correction).

## Questions for an independent reviewer

1. On T8030/Cebu B1, what exact ROM or SEP-side state can be read to
   distinguish the command-2 `0x241500004` wait, the earlier
   `0x11e8`/descriptor checks, and the later `0x2c68` image handoff?
   Please identify a *validated* AP-visible register/trace path before
   proposing a hardware read.
2. What is the type-2 48-byte record behind the fresh-ticket policy
   comparison, which stage writes/locks it, and does the captured
   `W23=1, W24=0` actually arise from that comparison? A similar A18
   previous-manifest mechanism is only an analogy, not T8030 proof.
3. Given the captured nonzero `SEPFW` tuple and opcode-6 mode byte
   `0x00`, does the kernel's `SEPFW` copy preserve the payload and length
   through the actual ROM handoff? Which validated SEP-side progress
   source or ROM PC can locate the stall *after* the earlier IMG4 ACK?
4. Is there an exact-build, guarded change that can make SEPOS send
   alive and `0xfd` while retaining stock AKS start? A bounded SKS
   endpoint wait alone does not satisfy this criterion.

The next device experiment needs a validated discriminator **after**
the saved-ticket IMG4 ACK, plus the verified `.ios2731/Ramdisk`
control recovery. The descriptor/mode diagnostic ended in a designed
kernel trap; the subsequent verified control boot reached userspace.
Private Serialis segments, IMG4s and ticket
material remain outside Git and should be provided separately only
through the operator's chosen channel.

## Host follow-up to independent mode assessment

An independent [historical T8030 emulator report](https://github.com/maxim-smirnov/mhi2-carplay-cluster/blob/main/docs/archive/internal-reference-2026-10-29/carplay-lab/IOS_VM_LAB.md#L117-L144)
reports `0xe5` on its normal iOS 14 SEP route and a diagnostic RSEP
selection that reached SEPOS. Its public ticket fixture is for
`18A5351d`; the cited runtime logs are local to that lab. This is a
reason to inspect mode-1 policy, not evidence that RSEP or a new ticket
will fix this physical `24C101` phone.

The A13 and XS host builders both wrap normal DeviceTree and KernelCache
payloads as `rdtr` and `rkrn`, then use recovery iBEC,
`rsepfirmware`, and `bootx`. These tags alone do not identify an
A13-only packaging error. On A13, a normal-root manual `sepi` load
reproduced the restore-load `0xe5`, so a restore root or extra RAM disk
is not necessary for that failure. Recovery iBEC context remains a
shared, untested influence. The exact kernel initializes the firmware
object's mode to zero. The direct saved-carrier trap found the final
opcode-6 byte still `0x00` after the conditional handshake. The fresh `0xe5` and
saved ACK both passed ROM's initial `sepi`/`rsep` type selection, which
argues against a simple mode/FourCC mismatch in those boots.
[A13 builder](../../scripts/boot_artifacts.py#L223),
[XS builder](../../../untethered-xs-liter8/scripts/boot_artifacts.py#L447),
[normal-root result](../runs/SEP_24C101_START_SKIP.md#fresh-sepi-on-normal-root-two-direct-manual-load-boots),
[opcode-6 ABI](../runs/SEP_24C101_START_SKIP.md#reissued-saved-nonce-ticket-host-comparison-and-rom-ack-timeout).

For mode 1, Cebu B1 ROM `0xb2c8..b2f4` skips the candidate 48-byte
comparison only when descriptor `+0xba` is nonzero. Parser
`0x8ff0..900c` sets that flag for a nonzero `AMNM` tag; direct host
checks found `AMNM` absent from both tested tickets. If the comparison
is reached, `0x9620` panics with status `0x79` for an invalid operand;
otherwise `0x5698` returns zero on equality. The observed `0xe5` still
allows an earlier parser `+0xc0` failure, an invalid cached record,
or unequal digests. No live record or ROM branch outcome was captured.
[Corrected instruction trace](../runs/SEP_24C101_START_SKIP.md#fresh-0xe5-w24-validator-bounded-host-trace).

[Apple's Boot Monitor description](https://support.apple.com/en-ca/guide/security/sec59b0b31ff/1/web/1)
places an additional ROM-to-Boot-Monitor reset before A13 SEPOS runs.
The published [SEP-TBM v2 `ucer/ucon` description](https://www.hexacon.fr/slides/inside_secure_enclave_processor_in_2025.pdf#page=27)
is for A17 and later and supplies no A13 fix. The guarded iBEC writer
and kernel packet capture settled the descriptor size and mode byte
at their AP-side boundaries, but not the ROM's post-ACK PC or whether
SEPOS began executing. Resolving fresh
`0xe5` needs the parser flag, `b1e8` outcome, record validity, and
48-byte equality from a validated SEP-side trace; resolving saved
post-ACK silence needs a ROM PC or validated progress source. The
diagnostic and control boot records are in the [direct run entry](../runs/SEP_24C101_START_SKIP.md#direct-saved-carrier-sepfw-descriptor-and-opcode-6-mode-capture).

A later read-only lockdown query on the verified control boot returned a
48-byte `BootManifestHash` exactly equal to SHA-384 of the saved IM4M,
and unequal to the tested fresh and reissued IM4Ms. The device's ECID,
model, and build were checked before comparison. After diagnostics relay
omitted `/chosen` properties, an approved temporary IORegistry reader
measured the live `/chosen/boot-manifest-hash` directly. Its 48 bytes
were nonzero and matched both lockdown and the saved IM4M digest. The
temporary device file was removed. **A zero live DeviceTree hash cannot
explain the control boot's missing post-ACK SEPOS messages.** The
patched diagnostic boot's live property was not read. These AP
readbacks also do not measure the SEP controller's cached type-2 record
during the earlier fresh `0xe5` boot, so neither failure is fully
explained. [Readback record](../runs/SEP_24C101_START_SKIP.md#normal-boot-ioregistry-query-limit-and-lockdown-manifest-readback).

The exact iBEC manifest builder at raw `0x248d8..249c8` can read 48
bytes from AP hardware `0x23b0b8000+0x30`. An Image4 validator output
can reach the same hardware through
`0x211cc..211e8 -> 0x654a4 -> 0x36a4c`; the RAM buffer can also be
seeded from the prior AP hardware value. The earlier report's
`0x65748` zero-result stub was misattributed: it serves the following
`trusted-boot-policy-measurement` property. No runtime capture shows
which iBEC writer arm ran during fresh `0xe5`, and no AP-to-SEP type-2
record equivalence is proved. [Corrected iBEC trace](../runs/SEP_24C101_START_SKIP.md#fresh-0xe5-mode-1-policy-comparison-host-trace).

On the saved-ticket post-ACK path, ROM `0x6bb8 -> 0xa668` can supply the
first 32 bytes of a parsed 48-byte `DGST` to command 2 when validity,
policy result, and a descriptor flag allow it; otherwise it supplies
zeros. The saved and fresh tickets' `sepi` `DGST` values are identical,
but the live selected arm is unknown. `0xa7a8 -> 0xb860` waits without
a timeout for command 2's busy bit to clear. No validated AP read of
that register or live ROM PC exists. This narrows the next direct
measurement; it does not establish a cause. [Post-ACK ROM trace](../runs/SEP_24C101_START_SKIP.md#post-ack-dgst-command-2-input-bounded-rom-trace).
