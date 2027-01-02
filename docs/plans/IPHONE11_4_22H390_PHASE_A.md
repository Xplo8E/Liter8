# iPhone11,4 / d331ap / 22H390 — Phase A inventory and baseline

**Status: Phase A complete (analysis only).** No resolver code, fixtures, or
`DeviceWorkflowRegistry` changes were made. Every row below names its exact
input file and SHA-256. Rows that failed those checks are listed under
"Discarded (not evidence)". Hardware steps are operator-only; see
[IPHONE11_4_PHASE0_RUNBOOK.md](IPHONE11_4_PHASE0_RUNBOOK.md).

Method per `docs/FIRMWARE_SUPPORT_GUIDE.md` Phase A: run every existing
resolver family against the clean 22H390 targets and classify each result as
`unchanged rule | signature drift | payload drift | ambiguous | missing`.
A resolver failure is evidence, never a bypass target.

## Environment

- Liter8 CLI: `.build/release/liter8` built from commit `b10c5df17082305bcbfcae047b5ba321f0164dba`
- IPSW: `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`
  (8,848,398,345 bytes, SHA-256 `52b81bed6e898dd58910fa9f624df50ff6e0a1f8497c8402e533f42850c9f68f`)
- Extraction: `fw prepare` completed as **extraction-only** (research); no
  workflow profile exists, so every device action refuses, as designed.
- Extraction tree (research-private, not committed):
  `~/Documents/code/firmware-research/22H390/work/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore`

## Identity (from `BuildManifest.plist`, not the file name)

- ProductVersion `18.7.12`, ProductBuildVersion `22H390`,
  SupportedProductTypes `iPhone11,2`, `iPhone11,4`, `iPhone11,6`
- The `d331ap` erase build identity carries `ApChipID = 0x8020` and
  `ApBoardID = 0x0A` (measured in the manifest, not assumed).
- Device classes in the manifest: `d321ap`, `d331ap`, `d331pap`; the
  `d331pap` (iPhone11,6) identity is out of scope for this port.
- No `DeviceWorkflowProfile` exists for this build; `fw prepare` printed
  "EXTRACTION ONLY … every device action (make-cfw, restore-cfw, boot,
  provision) will refuse." Workflow identity selection remains unresolved by
  design until a profile is created in Phase E.

## Clean inputs (d331ap manifest-selected components)

| Component | Path in extraction | Size (bytes) | SHA-256 |
| --- | --- | --- | --- |
| iBSS | `Firmware/dfu/iBSS.d331.RELEASE.im4p` | 1514065 | `0491368fd3288a716745c92be4f2816208754adeaad5bac59d6355461f2e4c48` |
| iBEC | `Firmware/dfu/iBEC.d331.RELEASE.im4p` | 1514065 | `65dcff862fe843a0fe81c39b0b14876a3bdee63bd188cd7e99cf456b3eef16c0` |
| iBoot | `Firmware/all_flash/iBoot.d331.RELEASE.im4p` | 1514065 | `3a5ff2891bd3e0c79ff0db7c4beef01661c6eb59123eea87da63add9a59f258f` |
| LLB | `Firmware/all_flash/LLB.d331.RELEASE.im4p` | 1514065 | `52ebd1c63b7974ca90a8306aeabcac89acc7d23d9db5275081735ec99141658e` |
| KernelCache (normal + restore, same path) | `kernelcache.release.iphone11` | 18958489 | `b98881a335dd2aaf7a3df88a7067c1b3f239dd45869f6d30d7d73e40ab1e3f92` |
| DeviceTree | `Firmware/all_flash/DeviceTree.d331ap.im4p` | 36334 | `3351aa7271f2200598d781b1dbd31fbaf96cf89565c52862961bc94f1a7d9cca` |
| SEP | `Firmware/all_flash/sep-firmware.d331.RELEASE.im4p` | 6308100 | `83e3b30fac0e4d0a775db92c78be0a2914a9877b91c875316d0cd03af61bb4ed` |
| RestoreRamDisk | `094-32147-046.dmg` | 176160795 | `18f76277d64f63cdfd77cf04c6620f3fad81b0c4c1e5fe0de4693a89357b17f9` |
| RestoreTrustCache | `Firmware/094-32147-046.dmg.trustcache` | 7461 | `c08aaefce96f1ac78b068c24b5c2bbdf2b540af2f526c946f7615e7e24e9a683` |
| OS (root filesystem) | `094-32673-046.dmg.aea` | 6710886400 | `98804f3002baa7febca495df5454a27df0caa4e9003e3239087a6f91867ea316` |
| StaticTrustCache | `Firmware/094-32673-046.dmg.aea.trustcache` | 78529 | `39000bb62314ea181cf5e9d67acb02dcc50b2b2720212c2d6f371637dd200223` |

Notes:
- The kernelcache path is shared by all three devices of this IPSW; it is the
  manifest-selected component for `d331ap`. Its on-disk form is compressed;
  the decompressed kernel is 58,114,048 bytes.
- **Boot-stage wrapper observation (measured):** `LLB`, `iBSS`, `iBEC` and
  `iBoot` for d331 are four IM4P wrappers (`illb`/`ibss`/`ibec`/`ibot`)
  around one **byte-identical payload** of 2,191,912 bytes, SHA-256
  `7d989b879cbcc25336b97320115f1c66da36669a19636058b54343f931ca6639`,
  description `iBoot-11881.140.96.700.4`. There is exactly one A12/iOS 18
  iBoot-stage binary in this build; plan differences between iBSS/iBEC
  components are plan semantics, not different binaries.
- The restore ramdisk is an `IM4P` (`rdsk`, description `0`) whose payload is
  an APFS image (176,160,768 bytes); the restore trustcache is an `IM4P`
  (`rtsc`) wrapper.

## Kernel baseline (slice 3b)

Input: `kernelcache.release.iphone11` (hash above; decompressed payload used
by `survey`/`inspect`).

- Embedded fingerprint (printed by `liter8 survey`):
  `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020` — matches the expected
  Darwin 24.6.0 / XNU 11417 target.
- `KernelResolverProfileRegistry` match: **none**. Every embedded profile
  fingerprint is `xnu-13432.*`/`RELEASE_ARM64_T8030` (iOS 27-era, T8030) —
  10 entries, e.g. `xnu-13432.2.10~2/RELEASE_ARM64_T8030` at
  `Sources/Liter8Core/Profiles/FirmwareProfile.swift:149`. No `xnu-11417`
  entry exists. Per the profile contract, no profile was guessed or
  approximated; kernel plans that require a profile refuse.
- Full per-plan `survey` table (verbatim capture in
  `slices/task4-guards-output.txt`, research-private):

| Plan | Result | Classification |
| --- | --- | --- |
| kernel restore | 20 records resolved | unchanged rule (pending Phase C review of each site) |
| kernel sandbox-public | 11 records resolved | unchanged rule (pending review) |
| kernel vm-fault-cs-bypass | 1 record resolved | unchanged rule (pending review) |
| kernel aks / sep / sep-silence / diagnostic | no candidate: `AKSUserClient::start SEP call` | signature drift or missing (anchor absent; decide in Phase B) |
| kernel boot / boot-jit / boot-policy / boot-public | no candidate: `spawn_validate_persona sibling guards` | signature drift or missing |
| kernel boot-tfp0 | refused: profile `unidentified` unsupported | missing (no KernelResolverProfile for xnu-11417) |
| kernel credential-manager | refused: profile `unidentified` unsupported | missing (profile; ACM variant work in Phase B) |
| kernel ppl-trust-cache | refused: profile `unidentified` unsupported | missing (profile-gated) |
| kernel ppl-allow-invalid | no candidate: `PPL pmap allow-invalid producer` | signature drift (PPL is PRESENT — see correction below) |
| kernel exception-port | no candidate: `kernel-exception-port enforcement byte load` | signature drift or missing |
| kernel sandbox | no candidate: `current_thread_ro` | signature drift or missing |
| kernel valeria | no candidate: `IOUSBDeviceInterface class-command callback owner check` | signature drift or missing |
| kernel vm-map-protect | no candidate: `vm_map_protect execute-downgrade gate` | signature drift or missing |

The `boot-policy`-family failures (`spawn_validate_persona`) are expected to
need new signature work for XNU 11417.

**Correction (Phase B, measured):** the Phase A hypothesis that "A12 has no
PPL, so the PPL family is missing by design" is **false** for this kernel.
The 22H390 kernelcache contains `pmap_ppl_lockdown_page_with_prot`,
`pmap_ppl_unlockdown_page_locked` and the `pmap_ppl_interface.c` log string
(k-anchors report, Ruling 1). The PPL family is therefore a real open resolver
gap (signature drift), not a measured absence. It is opt-in and not on the
`boot-public` composition path, but it must never be recorded as absent.

## iBoot / iBSS / iBEC baseline (slice 3a, explicit d331 inputs)

Inputs: `iBSS.d331.RELEASE.im4p` and `iBEC.d331.RELEASE.im4p` (hashes above;
identical inner payload per the wrapper observation).

| Plan | Input | Result | Classification |
| --- | --- | --- | --- |
| ibss-bootargs (`--boot-args "debug=0x8"`) | iBSS.d331 | 3 records: `ibss.boot-args.adrp` 0x30034 `620600f0 -> e2080090`; `ibss.boot-args.add` 0x30038 `422c0f91 -> 42403191`; `ibss.boot-args.string` 0x14cc50 (zeros -> `debug=0x8`) | unchanged rule |
| ibss-validate | iBSS.d331 | no candidate: `ibss-validate-asn1` | matcher gap, not a missing anchor (the string is present and unique, xref 0x2c984 on d331p; the old matcher required a `bl` predecessor) |
| ibss-normal | iBSS.d331 | no candidate: `ibss-validate-asn1` | signature drift |
| ibss-restore | iBSS.d331 | no candidate: `ibss-validate-asn1` | signature drift |
| ibss-ramdisk | iBSS.d331 | no candidate: `ibss-validate-asn1` | signature drift |
| ibss-skip-display-init | iBSS.d331 | no candidate: `ibss-skip-display-init` | signature drift |
| ibec-restore | iBEC.d331 | no candidate: `ibss-validate-asn1` | signature drift |
| ibec-ignore-pinot-failure | iBEC.d331 | no candidate: `ibec-diag-ignore-pinot-id-failure` | signature drift (OLED XS Max may not need the pinot plan at all — Phase B/E decision) |
| ibec-force-pinot-id (`--pinot-id 5`) | iBEC.d331 | no candidate: `ibec-diag-force-pinot-id` | signature drift (same note) |

Supporting measurement: `liter8 inspect <iBSS.d331> page-tail-runs` — 30
page-tail runs, largest `0x14cc40..0x150000` (13,248 bytes). The boot-args
string record lands inside that run (0x14cc50), i.e. the semantic
largest-zero-run selection rule still finds the same slot family on 22H390.
`iBEC.d331` prints an identical page-tail list, consistent with the identical
payload.

**Cross-device contamination flag:** `liter8 survey <dir>` auto-selected
`iBSS.d321.RELEASE.im4p` / `iBEC.d321.RELEASE.im4p` (payload 2,192,904 bytes,
a different binary) for the iboot rows of its table. Those survey iBoot rows
are **d321ap evidence and are excluded from d331ap claims**. Per-board
resolver evidence must come from explicit per-board inputs (as done here).
The survey command itself needs a board-scoping review before Phase D/E.

## DeviceTree baseline (slice 3d)

Input: `DeviceTree.d331ap.im4p` (hash above).

| Plan | Result | Classification |
| --- | --- | --- |
| devicetree restore | 1 record: del-prop `/defaults/content-protect` (payload 207632 -> 207596) | unchanged rule |
| devicetree normal | 4 records: del-prop `/defaults/content-protect`; set-prop `/defaults/no-effaceable-storage`; set-prop `/product/boot-ios-diagnostics`; set-prop `/chosen/ephemeral-storage` (payload 207632 -> 207676) | unchanged rule |

The d331ap tree carries all anchors the current resolvers require; no OLED
panel property has yet been measured for the (optional) pinot plans — that is
a Phase 0/E hardware-informed decision, not assumed here.

## Userland baseline (slices 3c + 3e)

Targets in this IPSW live in two places: the restore ramdisk
(`094-32147-046.dmg`, `IM4P/rdsk` -> APFS, read-only mounted locally for
measurement, detached after) and the AEA-encrypted OS volume
(`094-32673-046.dmg.aea`). No loose userland binaries exist in the tree
(census in `slices/slice-3c-userland.md`, research-private).

| Plan | Target | Result | Classification |
| --- | --- | --- | --- |
| userland restored-fdr | `/usr/local/bin/restored_external` in ramdisk (3,351,056 bytes, SHA-256 `4d40d853b6254a219f2c565b936acf70207eb45d57c795e2e55c72ec43aa75b6`) | 1 record: `restored-external.fdr-result` 0x7a4b4 `e0031aaa -> 000080d2` | unchanged rule |
| userland asr | `/usr/sbin/asr` in ramdisk (396,864 bytes, SHA-256 `d97dd831ed5f4bb2cfff7fdcc7269c4c0ac3b41cc6f09e22caf82644e4704eed`) | 1 record: `asr.signature-mismatch-branch` 0x24d20 `e0310035 -> 1f2003d5` | unchanged rule |
| userland coreauthd | OS volume | **not measured** (inside AEA-encrypted OS volume; AEA decrypt verified working during the guards run, so it is measurable — deferred to Phase B/E to avoid another 6.7 GB decrypt in Phase A) | not measured (with reason) |
| userland ctkd | OS volume | **not measured** (same reason) | not measured (with reason) |
| userland mobileactivationd | OS volume | **not measured** (same reason) | not measured (with reason) |
| userland commcenter | OS volume | **not measured** (same reason) | not measured (with reason) |

Resolver expectation sources (read-only): `Sources/Liter8Core/Resolvers/Userland/`
(`CoreAuthDResolver.swift`, `CTKDResolver.swift`,
`MobileActivationDResolver.swift`, `CommCenterDataActivationResolver.swift`,
`ASRSignatureResolver.swift`, `RestoredExternalResolver.swift`).

## TXM / SPTM presence (slice 3f) — measured fact

- `BuildManifest` (d331ap erase identity) contains manifest keys `ftap`,
  `ftsp`, `rfta`, `rfts`, but each is a **hash-only personalization entry with
  no `Path`** — no TXM/SPTM image file ships in the IPSW.
- `Info.VariantContents` lists `InstalledSPTM: Production` and
  `RestoreSPTM: Production`, and no file matching `*txm*/*sptm*/*fta*/*fts*`
  exists anywhere in the extracted tree.
- In the **decompressed** kernelcache (58,114,048 bytes, SHA-256
  `181893658858bf8a66d2bc60a54da70eb9f7324b1ddbd07295e178b0d9674782`,
  sanity-checked to print `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`),
  the only `sptm`/`txm` strings are NVMe/ANS2-driver strings
  (`AppleANS2CGv2Controller::GetNVMeSPTMQueueEntries()`, "TXM channel shared
  page"). There is no Apple SPTM/TXM monitor component in the kernel image.

Classification for all six TXM plans (`restore`, `boot`, `debug-mapping`,
`boot-debug`, `permissive-flags`, `boot-permissive`): **missing — no TXM
component exists in this firmware family** (A12/iOS 18). The iOS 27-era TXM
resolver family is expected to be entirely inapplicable; Phase B must confirm
that nothing else (e.g. trustcache handling) depends on TXM plan output.

## Restore components (slice 3e)

- Restore ramdisk `094-32147-046.dmg`: `IM4P` (`rdsk`), payload 176,160,768
  bytes, APFS; mounted read-only for the userland census above and detached
  cleanly (`hdiutil info` confirms no leftover liter8 mounts; only
  pre-existing Apple simulator images remain mounted).
- RestoreTrustCache `Firmware/094-32147-046.dmg.trustcache`: 7,461 bytes,
  `IM4P` (`rtsc`) wrapper. No Liter8 resolver targets trustcaches today
  (read-only source check); verification path is the workflow's trustcache
  validation, out of Phase A scope.

## Guard measurement (Task 4) — blocked, recorded verbatim

`liter8 survey <dir> --guards` (exit 1):

- Verified working: AEA key resolution for the OS volume from the
  BuildManifest, decryption of `094-32673-046.dmg.aea`, and read-only
  attachment of the decrypted rootfs. The launchd and launchd-cache guards
  were computed in-process but lost when the run aborted before printing.
- Verbatim blocker (`scripts/measure_guards.py` -> `device/patch_setup.py:212`):
  `ValueError: _TtC5Setup30BuddySafetyAndHandlingFlowItem controllerNeedsToRun has unexpected types None`
- Meaning: the iOS 18.7.12 Setup binary organizes
  `BuddySafetyAndHandlingFlowItem.controllerNeedsToRun` differently than the
  iOS 27-era shape `discover_targets` expects. This is a **measured
  incompatibility**, not a guard to copy from any n104 profile. No guard
  value was copied from an iPhone 11 profile; all four 22H390 guard values
  remain unprinted until Phase B adds an iOS 18 Setup discovery variant.
- Cleanup verified: no leftover mount.

## Unresolved / ambiguous patch IDs (explicit list)

1. `ibss-validate` (and every plan gated on `ibss-validate-asn1`:
   ibss-normal, ibss-restore, ibss-ramdisk, ibec-restore) — anchor absent;
   Phase B must re-derive the ASN.1 validation site for iBoot 11881.140.96.
2. `ibss-skip-display-init` — anchor absent; XS Max is OLED, so this plan may
   be inapplicable (missing) rather than drifted; decide from Phase 0
   hardware evidence.
3. `ibec-ignore-pinot-failure` / `ibec-force-pinot-id` — pinot anchors
   absent; same OLED/LCD decision applies.
4. Kernel profile-gated plans (`boot-tfp0`, `credential-manager`,
   `ppl-trust-cache`) — blocked on the missing `xnu-11417` profile.
5. Kernel anchor failures (`aks`, `sep`, `sep-silence`, `diagnostic`,
   `boot`-family, `exception-port`, `sandbox`, `valeria`,
   `vm-map-protect`, `ppl-allow-invalid`) — each needs a Phase B semantic
   decision (new signature vs. missing-by-design, e.g. PPL on A12).
6. Userland OS-volume plans (`coreauthd`, `ctkd`, `mobileactivationd`,
   `commcenter`) — not measured; measurable via the verified AEA decrypt.
7. All four pre-boot guards — blocked on the Setup discovery incompatibility.

## Discarded (not evidence)

- Three corrupted rows in `slices/slice-3a-runs.md` (`ibss-bootargs` exit 127,
  `ibec-force-pinot-id` bad-path error, `page-tail-runs` argument-order
  error) caused by corrupted tool input in one delegated run; all three were
  re-measured cleanly in `slices/slice-3a-runs2.md`.
- The first two sections of `slices/slice-3f-strings.md` ran `strings` on the
  compressed kernelcache file — invalid; superseded by the decompressed-kernel
  section.
- The iBoot rows of the plain `survey` table (d321 inputs, see contamination
  flag above). The kernel, devicetree-independent, and guard rows of that
  same capture remain valid (kernelcache is the shared manifest component).

## Phase B input summary

1. **Kernel:** add an `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`
   `KernelResolverProfile` (Phase B/D), then re-derive each failed anchor
   (`AKSUserClient::start`, `spawn_validate_persona`,
   `current_thread_ro`, `vm_map_protect`, `exception-port`, `valeria`,
   PPL family) semantically; decide missing-by-design cases (PPL) explicitly.
   `restore`/`sandbox-public`/`vm-fault-cs-bypass` resolve today and need
   Phase C review, not new signatures.
2. **iBoot:** re-derive the `ibss-validate-asn1` anchor for iBoot
   11881.140.96 (it gates 5 plans); decide the pinot/display plans from
   hardware evidence (OLED panel).
3. **Userland:** measure the 4 OS-volume plans via the verified AEA decrypt
   path; `restored-fdr` and `asr` are already unchanged-rule.
4. **TXM:** treat the family as inapplicable pending Phase B confirmation
   that no plan composition depends on it.
5. **Guards:** add an iOS 18 Setup `controllerNeedsToRun` discovery variant
   (payload/shape-aware, no weakening of the existing iOS 27 shape), then
   re-run `survey --guards` to print all four guards.
6. **Tooling:** review `survey`'s per-board component selection (d331 vs
   d321 auto-pick) before fixtures/profiles rely on it.
