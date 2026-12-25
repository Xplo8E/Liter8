# 22H390 (iOS 18.7.12) fixture oracles — iPhone XS Max / iPhone XS

Exact-build oracles for the two d331 boards of
`iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`. Each manifest
binds the clean input size and SHA-256, every resolved record (id, offset,
original bytes, replacement bytes) and the SHA-256 of the complete patched
output. Verification runs the resolver first and compares afterwards, so a
moved site fails as `missing patch <id>` rather than passing silently.

These fixtures are **oracles, not runtime offsets**: nothing here is read by a
workflow. A resolver must rediscover every site from the input binary.

Apple binaries are not in this repository. Point the suite at a private tree:

```bash
LITER8_FIXTURE_ROOT=/path/to/private/22H390/fixture-root make test-fixtures
```

Layout expected by the loader (`offsets/<build>/<binary>` beside
`fixtures/<build>/<board>/`):

| file under `offsets/22H390/` | size | SHA-256 (input of every manifest that uses it) |
| --- | --- | --- |
| `kernelcache.release.iphone11.bin` | 58,114,048 | `181893658858bf8a66d2bc60a54da70eb9f7324b1ddbd07295e178b0d9674782` |
| `iBSS.d331p.RELEASE.bin` | 2,192,904 | `53f5171fa86a0953065ec16b971bd0e861497cf042e071801d55d83ef275c22c` |
| `iBSS.d331.RELEASE.bin` | 2,192,912 | `7d989b879cbcc25336b97320115f1c66da36669a19636058b54343f931ca6639` |
| `restored_external` | 3,351,056 | `4d40d853b6254a219f2c565b936acf70207eb45d57c795e2e55c72ec43aa75b6` |
| `asr` | 396,864 | `d97dd831ed5f4bb2cfff7fdcc7269c4c0ac3b41cc6f09e22caf82644e4704eed` |
| `coreauthd` | 351,072 | `d479cb7f9de2531e85c5af0edd7d91ed9f4a29fea7e192565f7754f1440b22d7` |
| `ctkd` | 199,808 | `97c328e8a85248c0b3b0471a92aa0f13bebdc8a7730f1a43014dbeaf214e8657` |
| `mobileactivationd` | 3,018,768 | `17076de71a65e1096c74ee87ee6d4460748f2dfc7ffb9760ba4cf8439bfbb26e` |
| `CommCenter` | 31,113,088 | `77ef543a172aa293c1cbc43829789a8b83acafb468bf558b20b57dc2a7d8c44e` |
| `DeviceTree.d331pap.im4p` | — | `5766fb0ac2f8e18294c475dea652b155b96e798ca5dd618ce669b22092d89ab7` |
| `DeviceTree.d331ap.im4p` | — | `3351aa7271f2200598d781b1dbd31fbaf96cf89565c52862961bc94f1a7d9cca` |

`kernelcache.release.iphone11` in the extraction tree is the 18,958,489-byte
IM4P container; the manifest pins the 58,114,048-byte decompressed payload, the
same form the n104 suite stores. `restored_external` and `asr` come from
`RestoreRamDisk` (`094-32147-046.dmg`, itself an IM4P whose payload is the
disk image). One kernelcache, one root filesystem and one restore ramdisk serve
all three boards of this IPSW; only the iBoot payload differs.

Every record count, offset and digest below was produced by
`.build/release/liter8 fixture <component> <plan> <input> <manifest>` on these
exact inputs. `iBSS.<board>.RELEASE.bin` is both the iBSS and the iBEC payload:
on each board the two components are byte-identical, so one stored binary
serves all six iBoot plans (`ibec-restore` still names its own component in
`target.component`).

## Patch-ID sets: 22H390 d331pap ↔ 22H390 d331ap ↔ n104 24A435

Kernel plans (`jq -r '.expectedPatches[].id' | sort`):

| plan | d331pap | d331ap | n104 24A435 | note |
| --- | --- | --- | --- | --- |
| `kernel/restore` | 22 | 22 | 20 | +1 `launch-constraints.landing` (7) and +1 `ppl-trust-cache` (8) |
| `kernel/ppl-trust-cache` | 1 | 1 | — | not on 24A435 / T8030; T8020 PPL loaded-trust-cache helper, see (8) |
| `kernel/boot-policy` | 4 | 4 | 4 | identical ID set |
| `kernel/exception-port` | 1 | 1 | — | not fixtured on 24A435; resolves there only inside `boot-jit` |
| `kernel/credential-manager` | 50 | 50 | 52 | −2 records, see (1) |
| `kernel/sandbox-public` | 11 | 11 | — | 24A435 fixtures the opt-in `sandbox` family (46) instead |
| `kernel/vm-fault-cs-bypass` | 1 | 1 | — | not fixtured on 24A435 |
| `kernel/aks` | 22 | 22 | — | not fixtured on 24A435 |
| `kernel/sep` | 29 | 29 | 32 | −3 records, see (2) |
| `kernel/sep-silence` | 7 | 7 | — | the 24A435 count would be 10, see (2) |
| `kernel/valeria` | 15 | 15 | 15 | identical ID set |
| `kernel/mount-suid` | 3 | 3 | — | profile-gated `vfs-mount-common-nosuid-xnu11417-v1` signature; resolver-verified |
| `kernel/exec-setuid` | 77 | 77 | — | profile-gated `exec-handle-sugid-xnu11417-v1` signature (`75` shim words + `2` branch entries); resolver-verified, hardware unverified |
| `kernel/tfp0` | 5 | 5 | — | profile-gated `ios18_7_12-22H390-tfp0-v1` signature; resolver-verified, hardware unverified |
| `kernel/diagnostic` | 44 | 44 | — | not fixtured on 24A435 |
| `kernel/boot-jit` | 214 | 214 | — | first composed boot-plan fixture; the plan `fw get-boot` applies |

iBoot plans, each on its own board's payload (ID sets and replacement words
equal, offsets differ — see (5)):

| plan | d331pap | d331ap |
| --- | --- | --- |
| `iboot/ibss-validate` | 2 | 2 |
| `iboot/ibss-bootargs` | 3 | 3 |
| `iboot/ibss-normal` | 5 | 5 |
| `iboot/ibss-restore` | 5 | 5 |
| `iboot/ibss-ramdisk` | 5 | 5 |
| `iboot/ibec-restore` | 3 | 3 |

Userland plans, one root filesystem and one restore ramdisk for both boards:

| plan | d331pap | d331ap | n104 24A435 |
| --- | --- | --- | --- |
| `userland/restored-fdr` | 1 | 1 | 1 |
| `userland/asr` | 1 | 1 | 1 |
| `userland/coreauthd` | 1 | 1 | 1 |
| `userland/ctkd` | 2 | 2 | 2 |
| `userland/mobileactivationd` | 5 | 5 | 5 |
| `userland/commcenter` | 3 | 3 | — |

Per board: **542 records** — 506 kernel, 23 iBoot, 13 userland. The suite
asserts 1084 across the pair, so a dropped record fails on a count as well as on
the missing id.

The d331 `ibec-restore` plan carries 3 records, not 6: `IBECRestoreResolver`
emits no boot-argument record on iBEC (see its "Deliberately no boot-argument
record on iBEC" comment), so only the two validate records plus
`ibec.recovery-nonce.preserve` remain. The n104 24A435 iBEC does take boot-args
and stays at 6.

## One line per difference

1. **`credential-manager` is 50, not 52.** `AppleCredentialManager::updateAnalytics`
   is **measured absent** on xnu-11417 for this build: zero hits for its name
   string and zero hits for its method shape. The two missing records are
   `kernel.credential-manager.updateanalytics.result` / `.return`. The other 25
   present ACM methods and their family signature are unchanged. This is not
   "unnecessary": the operation does not exist in this binary.
2. **`sep` is 29, not 32; `sep-silence` is 7, not 10.** Two operations are
   **measured absent** here by a two-axis guard (name string *and* method
   shape): `AppleSEPManager::_didTimeout` (2 records) and the PRNG-reseed
   failure gate (1 record). The guard is what turns "I could not find it" into
   "it is not in this image"; the plans emit fewer records because the measured
   operations are absent, not because coverage was dropped.
3. **No `txm/restore` and no `txm/boot` counterpart.** Neither d331 erase
   identity carries `Ap,TrustedExecutionMonitor`,
   `Ap,RestoreTrustedExecutionMonitor` or `Ap,SecurePageTableMonitor`
   (measured from `BuildManifest.plist`), so there is no TXM input to pin. Both
   profiles therefore declare `optionalPassthroughFirmware:
   ["Ap,SecurePageTableMonitor", "PMP"]`; `WCHFirmwareUpdater` *is* present and
   stays mandatory.
4. **No `ibss-skip-display-init` and no `ibec-ignore-pinot-failure`
   counterpart.** Both resolvers produce no candidate on iBoot 11881.140.96
   (measured: exit 1, `resolver produced no candidate`). A fixture here would
   pin a failure, not an output, so both boot plans are empty.
5. **`ibss.boot-args.add` is board-specific: `42002791` on d331p, `42403191` on
   d331.** The word encodes the distance from the ADRP to the relocated
   boot-args page, which differs because the two iBoot binaries lay that page
   out differently (`ibss.boot-args.string` sits at 1,362,368 vs 1,363,024).
   Both values are *derived* from their own binary; neither is drift and neither
   may be copied to the other board. The two `ibss.validate-asn1` records — the
   callback epilogue's `b.ne` and the `mov x0,x20` it guards — are likewise 12
   bytes earlier on d331: `0x2c84c` / `0x2c850` (182,348 / 182,352) against
   `0x2c858` / `0x2c85c` (182,360 / 182,364) on d331pap. Their replacements are
   the same words on both boards (`1f2003d5`, `000080d2`). Earlier revisions of
   this directory pinned three records at `0x2c978` / `0x2c96c`; those offsets
   are the `__stack_chk_fail` call and its caller in the anchor's landing block,
   not the callback result, so they were replaced by the epilogue pair.
6. **`ibss-bootargs` has no `FixtureManifest` resolver on the n104 side.** The
   generator used to write a correct manifest and then fail its own read-back
   with `unknown resolver ibss-bootargs`; the fixture switch now names the
   resolver and pins the reviewed normal-boot literal.
7. **`kernel/restore` is 22, not 20; `diagnostic` 44; `boot-jit` 214; `tfp0` 5.** One of the
   two extra records over `24A435` comes from this site (the other is (8)): on
   this build the compiler emitted a **bare** `PACIBSP` at
   `mpo_proc_check_launch_constraints` (`0x218b588`, no `bti c` in front of it);
   `24A435` emitted `bti c; pacibsp`. The function has zero direct callers and is
   entered only through a `pacia`-signed `mac_policy_ops` slot (`blraa x20,
   x17`), so a stub starting at the entry deleted its first instruction and left
   no BTI landing pad. The stub now supplies one (`bti c; mov w0, #0; ret`),
   which adds `kernel.amfi.launch-constraints.landing` (`7f2303d5 ->
   5f2403d5`) and moves `.result` / `.return` four bytes later. Latent here —
   T8020 is ARMv8.3, before `FEAT_BTI`, so `bti c` executes as a `HINT`. It is
   not latent on a build that sets the page-table Guarded Page bit (`GP`),
   where the missing pad faults on `blraa` whatever `SCTLR_EL1.BT1` says; BT1
   only configures whether `PACIBSP` also accepts `BTYPE == 0b11`. The
   two-record form on `24A435` is unchanged byte for byte, and every measured
   n104 kernel keeps it through the `kernel-amfi-launch-constraints` legacy
   variant.
8. **`kernel/ppl-trust-cache` adds 1 record (`kernel.ppl.loaded-trust-cache-result`)
   to `kernel/restore`, `diagnostic`, and `boot-jit`.** T8020 enforces
   executable trust in PPL as well as AMFI; a live SSHRD boot on 22H390
   reached `launchd` (PID 1) and failed `com.apple.restored_external` with
   `OS_REASON_EXEC`, matching the T8020 PPL loaded-trust-cache check. The
   `ios18_7_12-22H390-d331` kernel profile registers
   `t8020-loaded-trust-cache-xnu11417-v1` / `loaded-trust-cache-true-v1`, which
   `KernelRestoreResolver` composes via
   `KernelPPLTrustCacheResolver.requiredRecords` (reaching `restore` (22),
   `diagnostic` (44), `boot-public` (131), and `boot-jit` (214)). Not applicable
   on n104 / T8030.

## DeviceTree: a whole-artifact oracle, not a `FixtureManifest`

DeviceTree plans emit structural changes, not `PatchRecord`s, so they cannot be
represented by a manifest. Their oracle is the artifact: the digest of the IM4P
`liter8 apply devicetree <plan> <in> <out>` writes, which is the same call
`make_cfw.py` and `boot_artifacts.py` make.

| board | plan | input IM4P SHA-256 | output IM4P SHA-256 | payload delta | changes |
| --- | --- | --- | --- | --- | --- |
| d331pap | restore | `5766fb0a…9ab7` | `84eb96969eea7d3755eff963bc7f94cd0aca52ed0a5dbd8b9568f848f92b50f3` | −36 | `del-prop /defaults/content-protect` |
| d331pap | normal | `5766fb0a…9ab7` | `ca37f18714ec04911e9e6114849ccfb790c22334ad7a0c91d7856e8cc4c9c88e` | +44 | the four normal-boot changes |
| d331ap | restore | `3351aa72…cca` | `3a085b5a94e91a5f7335cac53d817fb2a64c329d208bc8b916c4007796334b5d` | −36 | same single change |
| d331ap | normal | `3351aa72…cca` | `3fe6858c1416b9c8bcf8ef1639beeb6961617ebb4cbfe47a92a6d97c492a6c29` | +44 | same four changes |

`Release22H390FixtureTests.testEvery22H390DeviceTreeArtifactReproducesItsOutputDigest`
re-applies each plan twice from the same input and compares both outputs against
these digests, so a resolver or serializer change, or a non-deterministic
encoder, fails even though no patch ID moved.

## What is not covered here

- The opt-in kernel families that do not resolve on this build (`ppl-allow-invalid`,
  `vm-map-protect`, `current_thread_ro` for `sandbox`) have no fixture: they
  fail before producing records. They are off the `boot-jit` path. A skip in
  `survey` is a composition decision, not evidence about the binary.
  Concretely, `boot-jit` on this build is `boot-public` (131) plus
  `kernel-mount-suid` (3), `kernel-exec-setuid` (77),
  `kernel.exception-port.behavior-enforcement` (1),
  and the two PPL-restricted-entitlements records (2), for 214;
  `kernel.amfi.launch-constraints.landing` and
  `kernel.ppl.loaded-trust-cache-result` also reach this plan, through
  `kernel/restore`, which `boot-public` already composes. It does **not**
  carry a code-signing relaxation: no 11417 variant registers
  `kernel-codesign-invalid`, so there is no `ppl-allow-invalid`,
  `vm-fault-cs-bypass` or `vm-map-protect` record. Runtime patching of a signed
  page is expected to kill that process with `CODESIGNING / Invalid page`; the
  pinned 214 records are a plan, not evidence otherwise.
  `docs/runs/IPHONE11_6_22H390_RUNBOOK.md` lists this as unverified on hardware.
- `kernel-tfp0` is fixtured at 5 records and profile-gated on
  `ios18_7_12-22H390-tfp0-v1` / `task-for-pid-zero-slide-v3`. `boot-sep-tfp0`
  composes the shared boot plan with those 5 records (279 records on this
  kernelcache). No device runtime run exists yet; the cave location and slide
  readback are resolver-verified only.
- Nothing in this directory is device evidence (the files here are static
  binary oracles). iPhone XS Max (`iPhone11,6` / `d331pap`) is hardware-tested
  and promoted to `.reviewed` in `DeviceWorkflowRegistry`, while `iPhone11,4` /
  `d331ap` remains `.experimental` (`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`
  lists what remains unverified).
