# Fork `boot-sep` on iPhone 11 `24C101`: host-only check

Checked 2026-12-27. No device command was run. The phone remained in its
normal boot. Inputs came from the existing ignored `.ios2731` work directory.
No files under `/tmp` were used after the operator requested external storage.

## Inputs and tool versions

- Local baseline: `Xplo8E/Liter8` `7f584e3`, branch `research/sep-iphone11`
  tracking `origin/dev`.
- Sibling fork: `teppyboy/Liter8` `1d49a79`, branch `main`.
- Clean source IM4P:
  `.ios2731/iPhone12,1_27.3.1_24C101_Restore/kernelcache.release.iphone12b`
  (`krnl`, SHA-256 `920e250b3403c3fcbaebd2252eac3146a04465852df7cf36239c67be19428ac1`).
- Extracted clean payload, only for host analysis:
  `.ios2731/sep-research/kernelcache.clean.24C101.raw` (68,091,904 bytes,
  SHA-256 `4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1`).
- Fork CLI was built using Xcode 26.6 (`DEVELOPER_DIR=/Applications/Xcode-26-6.app/Contents/Developer`).
  The first Xcode 27.0 build failed in pinned `libcapstone-spm` before Liter8
  compilation. Build log: `../untethered-xs-liter8/.build/sep-build-xcode26.log`.

## Direct result

The fork's unmodified CLI was run on the clean 24C101 IM4P:

```sh
../untethered-xs-liter8/.build/release/liter8 resolve kernel boot-sep \
  .ios2731/iPhone12,1_27.3.1_24C101_Restore/kernelcache.release.iphone12b --json \
  > .ios2731/sep-research/fork-boot-sep.records.json \
  2> .ios2731/sep-research/fork-boot-sep.stderr
```

**Exit 1; zero records.** Stderr:

```text
firmware profile: unidentified
Error: resolver produced no candidate: reachable unclaimed padding cave for AKS selector-7 passthrough
```

The error comes from
[`KernelAKSSelector7PassthroughResolver.resolvePaddingCave`](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L369).
This is a real failure of the fork's `boot-sep` resolver on the 24C101
kernel, before any guarded patch application. No kernel output was produced.

## Why the cave search fails

The fork's resolver first uses the existing unique AKS `externalMethod`
signature, requires a `PACIBSP` entry, and accepts the relocatable instruction
at `entry+4`. The local 24C101 AKS plan independently found the same entry.
Host disassembly at clean raw file offsets:

```text
0x2158bc4  0xfffffff00915cbc4  d503237f  pacibsp
0x2158bc8  0xfffffff00915cbc8  d10683ff  sub sp, sp, #0x1a0
0x2158bcc  0xfffffff00915cbcc  a9146ffc  stp x28, x27, [sp, #0x140]
```

The cave code needs 51 instruction words plus 120 DER bytes, **81 words /
324 bytes**. [`resolvePaddingCave`](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L369)
requires a zero-filled run at least twice that size: **162 words / 648
bytes**, inside `com.apple.kernel`'s executable `__TEXT_EXEC` range. It
searches that specific fileset segment to avoid placing EL1 code in the
top-level fileset's `__PPLTEXT` or another executable range.

The reproducible read-only
[`cave_probe.py`](../../.ios2731/sep-research/cave_probe.py) followed the same
`LC_FILESET_ENTRY` and `LC_SEGMENT_64` fields as
[`normalKernelExecutableRanges`](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L439):

```text
Mach-O magic: 0xfeedfacf
com.apple.kernel fileset file offset: 0x8000
kernel __TEXT_EXEC file range: 0x31d8000..0x3a7dd38
zero runs in that range: 18
largest interior run: 16 words / 64 bytes
eligible runs >=162 words: 0
```

The complete probe output is in
[`cave_probe.txt`](../../.ios2731/sep-research/cave_probe.txt).

The top-level `__TEXT_EXEC` has larger page-tail padding elsewhere, including
`0x3a84008..0x3a88000`. Those bytes are **outside** the inner kernel
`__TEXT_EXEC` range and are excluded by the fork's own safety rule. The
failure is therefore insufficient permitted space, not an ambiguous AKS
signature or a rejected direct branch to an otherwise suitable candidate.

## A second independent blocker

The local CLI identifies the input as `ios273-24C69-n104ap`, with embedded
fingerprint `xnu-13432.62.1~10/RELEASE_ARM64_T8030`; its `kernel aks`
resolver emitted 22 records. The fork's profile registry has no `24C101`
entry. Running the fork's `kernel credential-manager` plan in isolation on
the same IM4P returned exit 1:

```text
firmware profile: unidentified
Error: kernel-credential-manager does not support firmware profile unidentified with signature variant none
```

`KernelBootWithSEPResolver` composes
[`KernelCredentialManagerResolver`](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L115).
This profile failure was measured independently. The full plan stops earlier
at the cave, so it did not reach this member in that invocation. At least
these two blockers must be addressed before the fork plan can emit records.

## Components that did resolve

| Read-only command on clean 24C101 input | Result |
| --- | --- |
| Local `profile <kernel IM4P>` | Recognized `ios273-24C69-n104ap`, covering `24C101` |
| Local `resolve kernel aks <clean raw> --json` | Exit 0, 22 records, AKS entry at `0x2158bc4` |
| Fork `resolve kernel sep-silence <kernel IM4P> --json` | Exit 0, 10 records |
| Fork `resolve devicetree normal-sep <DeviceTree.n104ap.im4p>` | Exit 0; removes `content-protect`, adds `no-effaceable-storage`, updates `ephemeral-storage`; payload 234,920 to 234,924 bytes |
| Fork `resolve kernel credential-manager <kernel IM4P> --json` | Exit 1, unidentified profile |
| Fork `resolve kernel boot-sep <kernel IM4P> --json` | Exit 1, no eligible AKS cave, zero records |

Private command outputs are in `.ios2731/sep-research/`. They contain no
device trace. The source IM4P and any generated CFW/boot artifacts were not
modified by these `resolve` calls.

## Porting implication

The fork's `boot-sep` implementation **does not work as-is** on this clean
`24C101` iPhone 11 kernel. Importing its profile table alone cannot solve
the first failure. A host-only port would need a different, independently
validated executable placement or a smaller ABI-correct shim, then the
24C101 ACM signature/payload profile carried by our baseline. Rerun the
complete `boot-sep` resolution and guarded apply into a separate output,
verify all record preimages, overlap and output integrity, and only then
consider an operator-directed hardware experiment. This check establishes
no live SEP, keybag, activation or boot outcome on the iPhone 11.
