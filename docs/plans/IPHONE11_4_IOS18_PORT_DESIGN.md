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
- Clean inputs: staged and hashed (IPSW sha256 52b81bed…; all d331ap component hashes in IPHONE11_4_22H390_PHASE_A.md); `fw prepare` is extraction-only
- Resolvers: 38/42 plans measured in Phase A (12 unchanged-rule records across 4 plans fully resolving; signature-drift/missing rows recorded per plan); 4 OS-volume userland plans not measured (AEA decrypt path verified)
- Guards: measurement blocked — iOS 18 Setup `controllerNeedsToRun` shape incompatible with `device/patch_setup.py` discovery (verbatim error in Phase A doc); no guard copied from n104
- Fixtures: none (Phase A forbids)
- Workflow profile: not created (Phase E)
- Device validation: Phase 0 attempt 1 PASSED (RP2350 pwn, PWND confirmed, iPhone11,6/d331pap, BDID 0x1A measured live); bar needs 2 more consecutive passes; Phase 0 runbook written for the operator (IPHONE11_4_PHASE0_RUNBOOK.md)
- Open risk: RP2350 transport repeatable-pwn bar incomplete (1/3); Phase A DeviceTree evidence measured on d331ap — d331pap rows need the same pass; 22H390 signing window; survey per-board component auto-selection (d331 vs d321) needs review; TXM/SPTM absent on A12/iOS 18 (measured) — plan composition must not depend on TXM
- Next action: Phase B resolver planning (kernel xnu-11417 profile + anchor re-derivation; ibss-validate-asn1; Setup guard discovery variant; OS-volume userland measurement)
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
