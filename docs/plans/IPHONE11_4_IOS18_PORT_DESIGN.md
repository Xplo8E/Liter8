# iPhone XS Max (iPhone11,4) / iOS 18.7.12 (22H390) port design

**Status: design for approval.** Nothing in this note authorizes a device
workflow. Every hardware-touching step needs the operator's explicit go-ahead
per the agent execution boundary in `AGENTS.md`.

## Intent and why

Bring an iPhone XS Max — the operator's **global** `iPhone11,6` (in hand,
`d331pap`, BDID `0x1A`, confirmed live from the pwned-DFU serial) and the
China `iPhone11,4` variant (`d331ap`, BDID `0x0A`) targeted alongside — to
the same end state the repo ships for iPhone 11: erase restore of patched
cFW, SSH ramdisk provisioning, rootless bootstrap with Sileo and tweak
injection, and a repeatable tethered normal boot from pwn DFU. Target
firmware: iOS 18.7.12 build `22H390`, the last line for A12 and still signed
at the time of writing.

Why this target: the operator owns the hardware and the 22H390 signing
window is the only real clock. The exploit side (usbliter8 T8020) is ready;
the firmware side is the work. Both boards share one IPSW, one kernelcache
and one root filesystem; they get separate measured profiles and separate
DeviceTree evidence. Hardware validation runs on `iPhone11,6` (the device
in hand); `iPhone11,4` advances through the evidence ladder as far as its
hardware allows.

## Reference and target

| Field | Reference (validated) | Target |
| --- | --- | --- |
| Product type | `iPhone12,1` | `iPhone11,4` + `iPhone11,6` |
| Device class | `n104ap` | `d331ap` + `d331pap` |
| Chip | T8030 (A13), `0x8030` | T8020 (A12), `0x8020` |
| Board ID | `0x04` | `0x0A` (d331ap) + `0x1A` (d331pap) |
| Firmware | iOS 27 (`24A435` et al.) | iOS 18.7.12 (`22H390`) |
| Kernel | XNU 27-era | XNU `11417.140.69.706.66~1` (`RELEASE_ARM64_T8020`, Darwin 24.6.0) |

Notes:
- The `22H390` IPSW is one archive for three devices (`iPhone11,2`,
  `iPhone11,4`, `iPhone11,6`). Each workflow profile pins its exact
  `d331ap`/`0x8020`/`0x0A` or `d331pap`/`0x8020`/`0x1A` identity; an
  ambiguous match must fail and require `--board`, never silently select.
- The 22H390 kernelcache is already staged outside the repo
  (`kernelcache.release.iPhone11,2_4_6`, unencrypted arm64e) for resolver
  research. Clean binaries stay research-private and out of commits.

## Goals

1. `d331ap`/`22H390` reaches **stage 4 (device reviewed)** in the four-stage
   support ladder, with all four tiers of evidence: resolver, fixture,
   experimental workflow, device run records.
2. The supported end state matches iPhone 11's: normal boot to SpringBoard,
   root SSH, apt/Sileo, ElleKit tweak injection, repeat boot from pwn DFU.
3. The port follows the documented working method (`FIRMWARE_SUPPORT_GUIDE.md`
   phases A–F), each phase with its own stopping condition.
4. The device-side bootstrap and tweak stack (Procursus bootstrap, ElleKit
   loader, the payloads pinned by `device/fetch_payloads.sh`) is validated on
   iOS 18/A12 as part of this port. If iOS 18 needs different payload
   versions, re-pinning them — with source, version, license and hash
   provenance — is in scope, not an afterthought.

## Non-goals (carried over from the iPhone 11 reality)

- SEP / passcode (broken on iPhone 11; A12 SEP behavior is a separate
  research question, not part of this port's success criteria)
- Cellular data, VoLTE (blocked inside the baseband on A13; A12 state unknown)
- Apple services / iCloud beyond App Store
- tfp0 and developer-tool integrations (came later for iPhone 11; follow-up work)
- iPhone11,2 / iPhone11,6 support in this pass

## Anti-goals (what would make this a failure even if it boots)

- Cloning iOS 27 resolvers and re-pointing offsets at 22H390 binaries
- Weakening any uniqueness check, mask, guard or fixture oracle to make a
  resolver pass
- Promoting the profile past `.experimental` before device evidence exists
- Known offsets entering runtime resolution as answers (fixture-oracle-only)
- Boot artifacts sent without `liter8-boot.json` validation, or provisioning
  without exact-build guards

## Constraints

- **Signing window:** erase restore requires Apple TSS for `22H390`. It is
  signed today; the plan front-loads risk discovery for that reason. If the
  window closes mid-port, the restore phase pauses until a signed build is
  chosen — resolver and fixture work retains its value either way.
- **Execution boundary:** `fw restore-cfw`, `fw boot*`, `fw bootstrap`,
  `fw provision`, raw `device/` steps, `idevicerestore`, and USB transports
  run only with explicit operator direction naming the device, build, work
  directory, action and expected data loss.
- **Erase restore destroys the phone's contents.** The operator decides when.
- **iOS 18 era divergence:** kernel (XNU 11417 vs 27-era), iBoot/iBSS/iBEC,
  userland and TXM behavior are all different from the reference builds.
  Some resolvers will need new signature families; whether A12/iOS 18 even
  ships TXM/SPTM separately is unverified and gets measured, not assumed.
- **usbliter8 transport: RP2350 (operator decision, 2026-12-06).** The
  RP2350 is upstream's supported, recommended transport. All four supported
  RP2350 boards build from the local fork (`~/Documents/code/usbliter8`,
  branch `rp2040-stability`, commit `c69e8a6`), including a fix for the
  Waveshare NeoPixel boards that were broken against pico-sdk 2.x; the
  board-agnostic stability fixes (sequence-tagged FIFO, IRQ-locked race loop,
  bounded identify retries) ship in these builds too. Phase 0's
  repeatable-pwn bar gates on the RP2350 transport. The RP2040 builds remain
  available as an optional side track (upstream documents RP2040 as
  unstable; its hardware validation is no longer a gate for this port).

## Approaches considered

1. **Pure ladder** — all host-side resolver/fixture work first, hardware
   untouched until artifacts verify. Fully reviewable, but resolver work for
   a new firmware era would start blind and the transport would go
   unvalidated for weeks.
2. **Hardware-informed hybrid (chosen)** — same ladder, preceded by a short
   Phase 0 that uses the hardware in hand to validate the RP2350 transport
   pwn and measure the actual A12/iOS 18 boot chain from pwned DFU. Resolver
   work then starts from measured facts. Costs one DFU session; every
   device-touching command still needs explicit operator approval.
3. **Clone-and-point** — copy the iOS 27 resolver set and adjust offsets.
   Ruled out by the repo contract; it produces a liability, not a port.

## The design: phased ladder with a hardware recon front

### Phase 0 — hardware recon (chosen, operator-supervised)

1. Flash the RP2350 firmware (operator's board; artifacts under
   `~/Documents/code/usbliter8/artifacts/`); pwn the XS Max into Pwned DFU;
   confirm the `PWND:[usbliter8]` serial and `CPID:8020`. Read-only for the
   phone (leaves DFU state on reboot). Validates the transport early.
2. From pwned DFU, query the boot chain with `irecovery` (iBoot/iBSS versions,
   image modes, available commands) and record how the T8020/iOS 18 chain
   differs from the A13/iOS 27 one. This evidence feeds Phase A.
3. Stop condition: RP2350 pwn is repeatable (3 consecutive successes) and a
   boot-chain recon note exists under `docs/plans/`. Failure does not skip
   this gate: the port holds here until the RP2350 transport passes it.

### Phases A–F — per `FIRMWARE_SUPPORT_GUIDE.md`, unchanged

- **A — inventory and baseline:** extract the 22H390 IPSW with `fw prepare`
  (extraction-only, research-marked), stage clean binaries, run every
  existing resolver against them, classify each result (unchanged rule /
  signature drift / payload drift / ambiguous / missing). No fixtures, no
  registry changes.
- **B — resolver implementation:** implement only Phase A's recorded
  failures; shared semantic rules where control flow proves them, new
  profile signature/payload variants where the difference is family data.
  Evidence record per non-trivial correction; focused negative tests.
- **C — independent review:** fresh-context review of clean binaries and the
  code diff; derive each match before reading the proposed offset.
- **D — fixture generation:** fixtures for the full required plan from
  reviewed clean binaries under `fixtures/22H390/d331ap/`; manifest reload
  and patch-ID-set comparison against the reference build.
- **E — workflow profile:** experimental `DeviceWorkflowProfile` with the
  measured identity and the four guards from `liter8 survey --guards`
  (launchd, launchd cache, cache daemon count, Setup method count), plus a
  `bootPlan` decided from Phase 0 evidence (e.g. whether `d331ap` needs the
  n104 display workaround — measured, never assumed).
- **F — device evidence:** with explicit operator direction for each step:
  erase restore, SSHRD provisioning, bootstrap, normal boot, repeat boot,
  then post-boot finalization and repeat health checks. The profile is
  promoted to `.reviewed` only after finalization and repeat health checks
  pass — matching the guide's promotion criteria — and then the run record
  goes under `docs/runs/`, the regression test is added, and all test tiers
  run.

### State block (maintained at the end of this note)

```markdown
## Current state

- Target: iPhone11,4 (d331ap, BDID 0x0A) + iPhone11,6 (d331pap, BDID 0x1A) / 22H390 (iOS 18.7.12); operator hardware in hand: iPhone11,6 (d331pap)
- Clean inputs: staged and hashed (IPSW sha256 52b81bed…; kernelcache 18189365…). iBoot-stage payloads: d331p 53f5171f…, d331 7d989b87… — NOT the same binary, so per-board evidence is required.
- Resolvers (measured by the controller on the real kernelcache, `make release` exit 0; the iBoot-stage lines below describe the post-merge branch that reworks `ibss-validate`, not `main` 9f6b18f, which still patched the `__stack_chk_fail` block): iBoot stage complete on d331p and d331 (A12 form: the validation callback epilogue's canary `b.ne` and its `mov x0,x20` result are patched; the earlier fall-through variant in 0dff9e4 patched the `__stack_chk_fail` block instead and was removed). Kernel profile `ios18_7_12-22H390-d331`: boot-public 129 records, boot-jit 130, aks 22, sep 29, sep-silence 7, diagnostic 42, valeria 15, restore 20, boot-policy 4, credential-manager 50, sandbox-public 11, exception-port 1 — all exit 0. Userland: restored-external, asr, ctkd, CommCenter, coreauthd, mobileactivationd. DeviceTree: both plans.
- Recorded absences on xnu-11417 (two-axis verified; overridable by the operator): AppleSEPCredentialManager `updateAnalytics`; AppleSEPManager `_didTimeout`; the PRNG-reseed gate.
- Guards: all four MEASURED on the real 22H390 rootfs (launchd e2323c09…, cache e1a88838…, 628 daemons, 58 Setup controllers). They differ from every n104 profile and were never copied.
- Fixtures: 23 oracles under fixtures/22H390/d331pap/ (+ d331ap). `make test-fixtures`: 3/3 pass, 0 skipped. boot-jit `apply` output equals the fixture `expectedOutputSHA256` (c8217bbc…).
- Workflow profiles: `iphone11,6-d331pap-22H390` and `iphone11,4-d331ap-22H390`, both `.experimental` — every device step requires `--experimental`.
- Test tiers (controller-run on main): `make release` 0; `make test` 250 run / 61 skipped / 0 failed. Orchestrator-run: `test-full` 268/73/0; `test-e2e` 2 SKIPPED (proves nothing); `integration` exit 2 on the pre-existing, BASE-identical `rootfs-cleanup` /var failure. Every n104 tier NOT RUN (private binaries absent): the iOS 27 reference path is restored by construction and unit test, not by a fixture run.
- Device validation: FIRST HARDWARE EVIDENCE, 2026-12-16 (iPhone11,6 / d331pap / 22H390). Erase-restore attempt 1: the patched iBSS booted from pwned DFU through the RP2350 transport (device re-enumerated in recovery mode) and Apple signed the APTicket (`captured and validated ApImg4Ticket`, `apticket.im4m` saved, 8,258 B — a fallback now exists if signing drops). The re-encoded iBEC was uploaded and REFUSED (`Device did not disconnect. Possibly invalid iBEC`). Compression was the first hypothesis (stock iBEC.d331p is LZFSE `bvx2`; the CFW copy was uncompressed), addressed in c651b04 by `preservesIM4PCompression: true`. That was NECESSARY BUT NOT SUFFICIENT and is NOT the root cause: a re-encoded LZFSE iBEC (attempt 2, 1,521,871 B), a near-stock iBEC carrying only the boot-argument record (attempt 3), and stock iBSS plus the CFW iBEC (attempt 4) were all refused identically. The phone was NOT erased by attempts 1-6. Phase 0 pwn PASSED once on the iPhone11,6 (`PWND: usbliter8`, `CPID: 0x8020`, `BDID: 0x1a`, `MODEL: d331pap`); the 3-consecutive-pass bar was WAIVED by the operator after attempt 1, not met, so transport repeatability is unmeasured. `docs/runs/IPHONE11_6_22H390_RUNBOOK.md` is a runbook, not a run record.
- Device validation: hardware continues, 2026-12-16. (a) Apple's unmodified iBEC is ACCEPTED (`Recovery Mode Environment: iBoot-11881.140.96.700.4`), while every liter8-patched iBEC is refused; fixed in d90e5e9 with `patchesRestoreIBEC: false`, which keeps the shipped container byte for byte, and verified on hardware. (b) A stock erase-restore of the same IPSW from the `.ipsw` file completes end to end (`Restore Finished`, device boots, setup finishes), so host, cable, TSS, idevicerestore and the ASR path are all proven.
- Device validation: IM4P repack is PROVEN CORRECT, 2026-12-16. Repacking Apple's unmodified kernel payload through `compression_encode_buffer(0x891)` reproduces Apple's container byte for byte (sha256 `b98881a3...`). Container structure, LZFSE block magics (90 x `bvx2` + one `bvx$`) and the trailing compression integers also match. Repacking is not a failure mode; look elsewhere before blaming it again.
- Device validation: the d331 kernel restore plan is the remaining blocker, 2026-12-16. With iBEC, DeviceTree, RestoreRamDisk, RestoreTrustCache and rootfs all byte-identical to Apple's, `kernelcache.release.iphone11` was the ONLY differing file and the restore still failed at `Failed to place device in restore mode`. The screen never leaves the cable/laptop recovery UI after `setenv boot-args rd=md0 nand-enable-reformat=1 -progress -restore` plus `bootx`, so the kernel never takes over (30 s `cond_wait_timeout` in `vendor/idevicerestore/src/recovery.c:501-520`). The `kernel restore` plan resolves 20 records on this build.
- Cost note: every failed `bootx` runs with `nand-enable-reformat=1`, so the NAND is reformatted and the device needs a full stock restore (~25 min) before the next attempt. Budget one hypothesis per hardware cycle and bisect rather than scan.
- Device validation: `fw boot-rd` is the cheap, non-destructive probe, 2026-12-16. Unlike `restore-cfw` it does not set `nand-enable-reformat=1`; its boot arguments are the iBSS-baked `rd=md0 -v wdt=-1 debug=0x2014e backlight-level=1024`. A failed cycle costs ~10 minutes and the installed iOS survives, so kernel questions should be asked there first.
- Device validation: the SSHRD boot set was signed against a stale nonce, 2026-12-16. `fw get-rd` signs every component with a captured `apticket.im4m`. That ticket's IM4M carries `BNCH` `e11fa717...797c`, while the device presented `46d2dbd8...9f7`; APTickets are nonce-bound and the nonce is regenerated on every boot, so a pre-signed boot set can never match. The NONC stayed byte-identical across three consecutive `bootx` calls, which is the signature of a boot rejected before it runs rather than one that crashed. `recovery.c`-style flows avoid this by reading `ApNonce` after iBSS and requesting a fresh ticket; `get-rd` does not.
- CONSEQUENCE FOR EARLIER EVIDENCE: the boot-rd control cycle that ran with Apple's unmodified kernel was invalid as a control, because no kernel could have booted with that ticket. The 20-record `kernel restore` plan has therefore NOT been shown to break the ramdisk boot. Only the erase-restore evidence (`RestoreKernelCache` with a fresh TSS ticket) still implicates it, and that evidence is one observation, not a bisect.
- Secondary defect: `scripts/device_boot.py` sends `bootx` without ever setting boot-args at runtime. The proven A12 flow sets them immediately before `bootx` and records that the baked-in arguments alone were not enough.
- Open risks: (1) boot-jit carries NO code-signing relaxation on this build (no 11417 variant for `kernel-codesign-invalid`) — tweaks that rewrite signed pages are expected to die with `CODESIGNING / Invalid page`, so ElleKit injection is unproven; (2) the launchd `--reclaim-metadata` shape is exercised only on a synthetic Mach-O — a wrong shape does not boot, the top device risk; (3) `preservesIM4PCompression` — RESOLVED by hardware: d331 iBoot requires the shipped LZFSE (c651b04); (4) the SEP shim and the valeria `tbz #0` predicate were never evaluated on A12 hardware; (5) Summit display-init has no target — the panel may stay dark with working SSH; (6) the selector-8 dispatch trace never closed (valeria setter identity rests on vtable slot 16 + the slot-14 `stp`); (7) PPL family, `current_thread_ro`, `vm-map-protect` unresolved (opt-in, off the boot path); (8) the 22H390 signing window.
- Next action: operator runs runbook steps 1–16 on the iPhone11,6 (step 5 is an ERASE and needs Apple's signing window open).
```

## What's left to the builder

- Phase A's actual resolver classification results drive B; nothing about
  them is decided here.
- Whether A12/iOS 18 ships TXM/SPTM separately, and what that implies for
  the kernel plan composition — measured in Phase A.
- Exact guard values and bootPlan for `d331ap` — measured in Phase E.
- The signature-family split (which 27-era rules survive as shared semantic
  rules vs. which need new variants) — decided per-evidence in Phase B.
- Timing of the erase restore within the signing window — the operator's
  call, when Phase F is reached.
