# iPhone 11 `24C101` SEP resolver port

This documents the host port at the time it was built. Subsequent device
results and the current limits are in
[the research checkpoint](../runs/SEP_24C101_CURRENT_STATE.md).

Host research on 2026-12-27, branch `research/sep-iphone11` based on
`origin/dev` `7f584e3`. Target is `iPhone12,1` / `n104ap`, iOS 27.3.1
`24C101`. At the time of the port, this had **resolver and guarded-output
evidence** only; the phone had not been contacted or rebooted. A subsequent
[three-way device run](../runs/SEP_24C101_N104AP_2026-12-27.md) found that
`boot-sep` stops before lockdown with either DeviceTree plan, while the
`boot-jit` serial control reaches the Home screen. This does not establish a
live SEPOS reply.

The earlier [fork diff](FORK_SEP_CODE_DIFF.md) describes the original
implementation. The [fork host check](SEP_24C101_HOST_CHECK.md) records why
its unmodified resolver failed on our kernel. The
[existing device run](../runs/IOS_27_3_1_24C101_N104AP.md) validates the prior SEP-less workflow;
it does not validate this optional plan.

## What changed

| Owner | Ported behavior |
| --- | --- |
| `KernelAKSSelector7PassthroughResolver.swift` | Adapts the fork's selector shim to 53 code words plus its 120-byte DER state. It uses our unique AKS `externalMethod` anchor, preserves `PACIBSP`, branches from entry+4, synthesizes only handle-0 selector 7/17/35 replies, and resumes the original entry+8 path otherwise. Its A13 cave placement and selector-17/35 output-count guard are new. |
| `KernelSEPResolver.swift` | Exposes the already-reviewed unique AKS entry match to both old and new resolvers; the old AKS plan's bytes do not change. |
| `KernelTFP0Resolver.swift` | Exposes its 14-word shared-gap reservation so the new shim cannot overlap it, even when tfp0 is not selected. |
| `KernelPlanResolvers.swift`, registry and CLI plan map | Adds `boot-sep`, retaining the local `boot-jit` members except that the 22-record AKS stub is replaced by the 84-record selector shim. SEP failure-silencing and CredentialManager remain in the plan. |
| DeviceTree patcher | Adds `normal-sep`: remove `/defaults/content-protect`, set `/defaults/no-effaceable-storage=1` and `/chosen/ephemeral-storage=1`, omit `/product/boot-ios-diagnostics`. The BAA rationale is from the fork, unverified here. |
| `fw get-boot` and `boot_artifacts.py` | Explicit `--with-sep` selects the matching kernel and DeviceTree plans and writes `withSep: true` into the normal boot manifest. It is off by default, refuses `--tfp0`, and the Swift prepared-action gate limits artifact generation to `iPhone12,1/n104ap 24C101`. Inherited `LITER8_WITH_SEP=1` cannot select it. No device boot command changed. |

The old normal plan is unchanged by default. On the clean raw kernel, direct
`boot-jit` versus `boot-sep` resolution returned 135 versus 197 records:
**22 old AKS records removed, 84 new AKS records added, 113 common records
identical**. The new plan does not NOP `AKSUserClient::start`. The ordinary
selector path in `externalMethod` remains reachable through the shim's
displaced `SUB SP,SP,#0x1a0` and branch back to entry+8. This is a code-path
property, not proof that SEPOS answers on this device.

## A13 placement and ABI evidence

The fork scanned only the inner `com.apple.kernel::__TEXT_EXEC` file bytes.
On this kernel its largest eligible interior zero run was 64 bytes, below
the original fork shim's 324 bytes. It also lacked our 24C101 CredentialManager profile.
Our local profile already supplies that member; the port solves cave
placement using the kernel gap shared by existing local resolvers.

| Clean `24C101` location | File range | Meaning |
| --- | --- | --- |
| Sandbox reservation | `0x3a81480..0x3a81504` | 33 words |
| Valeria reservation | `0x3a81504..0x3a8153c` | 14 words |
| tfp0 reservation | `0x3a8153c..0x3a81574` | 14 words; independently observed in the clean `boot-tfp0` record |
| New SEP shim | `0x3a81574..0x3a816c0` | 83 words / 332 bytes, all-zero preimage |

The location is derived from the unique five-instruction function tail used
by `KernelSandboxResolver.cavePredecessor()`, then the three named reservation
lengths. The resolver checks that the candidate is in the top-level RX
`__TEXT_EXEC` file mapping, follows the `com.apple.kernel::__KLD` file end,
lies within that inner segment's RX VM range, shares an aligned 4 KiB block with its
file-backed text, is zero-filled, has no pre-existing direct or conditional
branch or chained pointer reference, and is reachable in both directions by
ARM64 `B`. No fixed file offset is a runtime fallback. It fails closed if
these checks no longer hold.

The clean input's `__KLD` file bytes end at `0x3a81480`; its RX VM range is
`0xfffffff00aa84000..0xfffffff00aa88000`. The new cave's VA is
`0xfffffff00aa85574..0xfffffff00aa856c0`. At the AKS entry, file
`0x2158bc4` is `PACIBSP`; file `0x2158bc8` is the displaced
`SUB SP,SP,#0x1a0`. The branch to the cave encodes `0x1464a26b`; the
shim's word-52 return to file `0x2158bcc` encodes `0x179b5d62`.

An independent host scan of all 10,792,960 top-level executable words found
zero direct/conditional branch, ADR, literal-load or ADRP-page references to
the cave, and zero aligned full-VA or chained-pointer references. The runtime
resolver guards direct/conditional branches and chained pointers. **The cave
is past the inner `__KLD` file size.** Outer RX mapping and inner VM metadata
make it a static candidate; only live kernel readback or execution can show
whether the loader preserves these patched bytes. A zero-filled replacement
at load time would invalidate the shim despite every host check passing.

## A13 selector ABI check and fork correction

The bounded radare2 disassembly is saved in ignored
[aks-24C101-disasm.txt](../../.ios2731/sep-research/aks-24C101-disasm.txt).
It was produced from the clean raw kernel with
`R2_NOPLUGINS=1 r2 -a arm -b 64 -n -m 0xfffffff007004000`
and bounded `pd` windows at the VAs below.
The local SDK `IOUserClient.h` names the LP64 argument fields; the target
instructions independently show their offsets.

| A13 stock path | Observed instructions and consequence |
| --- | --- |
| `externalMethod` `0xfffffff00915cbc4` | `PACIBSP`; `SUB SP,SP,#0x1a0` at +4; `mov x21,x2` and `mov x20,x1` preserve the arguments pointer and selector. Stock epilogue uses `RETAB`. The shim's fast return leaves SP unchanged; its passthrough executes the displaced `SUB` before resuming entry+8. |
| Selector 7 `0xfffffff009154bec` | At `0x9154c10`, `[args+0x28]` must be input count 1; at `0x9154c1c`, `[args+0x50]` must be output count 1. It loads scalar input pointer `+0x20` and a 32-bit handle. Its success path stores a zero-extended 64-bit scalar via `+0x48`. The shim matches these count and output shapes. Its 64-bit nonzero-handle check is conservative: unusual nonzero upper bits pass through to stock. |
| Selectors 17/35 `0xfffffff009155b10` | Stock accepts input count 0 or 1. The count-0 path at `0x9155b38` and count-1 path at `0x9157544` both require `[args+0x50] == 0`; otherwise stock returns `0xe00002c2` (`kIOReturnBadArgument`). The fork's 51-word shim omitted this guard and could write 120 bytes then return success for an invalid call. Our words 15/16 load `+0x50` and branch to stock when nonzero. |
| Output helper `0xfffffff009143018` | `+0x68` selects inline output versus descriptor; inline size is `+0x60`, inline pointer `+0x58`. The shim handles the inline form and passes descriptor cases to stock. |

The 19 internal conditional targets and ADR into the DER blob were decoded
independently after inserting the guard. This validates the static control
flow. It does not prove that the A12-derived 120-byte DER is an appropriate
A13 reply. Stock selectors 17 and 35 also send different downstream flags;
their native replies cannot be assumed identical.

The hook at `externalMethod+4` returns before the stock command-gate and
dispatcher checks at `0x915cc68..0x915ccb0` and
`0x915303c..0x91530f8` for synthesized calls. Their full semantics were
not recovered in this bounded pass. That early return is an explicit
behavioral difference and an open device-research question, not a proven
security impact. Nonmatching calls still resume the stock path.

## Reproducible host result

Private inputs and outputs are under ignored `.ios2731/sep-research/`. No
ticket, nonce or device log is copied into this report. The clean raw kernel
is 68,091,904 bytes, SHA-256
`4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1`.

```sh
TMPDIR="$PWD/.ios2731/sep-research/tmp" \
  .build/release/liter8 resolve kernel boot-sep \
  .ios2731/sep-research/kernelcache.clean.24C101.raw --json \
  > .ios2731/sep-research/local-boot-sep.port-records.json

TMPDIR="$PWD/.ios2731/sep-research/tmp" \
  .build/release/liter8 apply kernel boot-sep \
  .ios2731/sep-research/kernelcache.clean.24C101.raw \
  .ios2731/sep-research/kernelcache.boot-sep-port.24C101.raw \
  --records-out .ios2731/sep-research/local-boot-sep.port-apply-records.json
```

Both commands exited 0 with 197 records. Their record JSON documents are
identical. Guarded apply output SHA-256 is
`1348dd73cc39c362a077291b46e87df4704bf4b7c58566a56faf7c6a8ac6743e`.
Independent Python replay verified every original preimage, equal nonempty
replacement size, nonoverlap, and exact output equality; 712 bytes changed
and no byte outside the records changed. An independent ARM64 immediate
decoder checked 19 internal conditional branch targets and the ADR into the
DER blob. The original input was not modified.

`apply devicetree normal-sep` on the clean 24C101 IM4P also exited 0. It
removed `content-protect`, added `no-effaceable-storage`, updated
`ephemeral-storage`, and changed payload length 234,920 to 234,924. Output
IM4P SHA-256:
`d009c92fec6a4c24e02391c6e36191bd86f17b088d2fbc895d6b40ddfceaabbf`.

Verification run with Xcode 26.6 and `TMPDIR` on the external SSD:

- Release `liter8` build: passed.
- Exact 24C101 selector shim tests: passed, including branch words, guarded
  apply, corrupted-cave refusal, missing/duplicate AKS entry refusal and the
  complete `boot-sep` output digest compared with the `boot-jit` record set.
- Exact 24C101 DeviceTree test: passed, including output hash and idempotency.
- Fast release Swift suite: 191 XCTest cases, 55 private-fixture skips, zero
  failures; 23 Swift Testing cases passed.
- Python workflow suite: 91 cases, 2 skips, zero failures. The three new tests
  cover plan selection, conflict rejection, manifest marking and mismatch refusal.
- CLI option checks: `get-boot --help` lists `--with-sep`; combining it with
  `--tfp0` exits 64; `fw boot --with-sep` is rejected by the parser.

The skipped private fixtures do not validate old builds. The host workflow
was not run through ticketed `fw get-boot`; no IMG4 boot set was signed.
One intermediate Swift test build stopped because its source file changed
during compilation; the stable-source rerun and final release build passed.
`make check` and `Tests/cli_assert.sh` were not run: the latter hardcodes
`/tmp/.a_out` and `/tmp/.a_err`, contrary to the operator's storage constraint.
The scoped CLI checks above were run directly without those files.

## Next discriminating experiments

1. **Before pwnDFU:** preserve the existing `.ios2731/Ramdisk` boot set, then
   build a separate 24C101 research boot set with `fw get-boot --with-sep`.
   Verify its manifest, every artifact hash, the `boot-sep` records and the
   `normal-sep` DeviceTree. Do not overwrite the known-good boot set. Keep
   ticket material private.
2. **First hardware check:** boot only that exact n104ap 24C101 set under an
   operator-directed pwnDFU session. Collect serial/panic/SSH outcomes. A
   failure at the first AKS call, especially an undefined instruction at the
   shim VA, tests whether the `__KLD` tail survived loading. A successful
   kernel boot alone does not show that the shim executed.
3. **AKS split:** with a booted research set, probe selectors 7, 17 and 35
   for handle 0, then a nonzero handle and an unrelated selector. Compare
   return code, output length and DER contents. The former should take the
   synthetic path; the latter must reach stock AKS. Observe SEP endpoint
   activity independently so a plausible synthetic response is not mistaken
   for a live SEPOS reply.
4. **Service integration:** inspect the currently installed `ctkd` identity
   before any change. The fork restores stock `ctkd`, creates a SEP bag and
   uses narrow process shims. Our current provisioning still installs the
   SEP-less `ctkd` patch, so hardware-backed CryptoTokenKit and keychain
   success cannot be inferred from this kernel port. Stage those changes as
   separate guarded experiments after the AKS split is measured.
5. **Regression pass:** on first and repeat boot check SSH recovery,
   SpringBoard, app launch, pairing, Wi-Fi and Sileo. Record activation,
   identity signing and keychain operations separately and distinguish fresh
   results from cached state. Cellular remains untested without a SIM/eSIM.

No device mutation was performed in this port. Hardware work still needs the
exact device, build, work directory, action and expected data-loss boundary
specified by the operator as required by the project `AGENTS.md`.
