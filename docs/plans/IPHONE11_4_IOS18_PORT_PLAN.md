# iPhone11,4 / 22H390 Port Implementation Plan — Phase 0/A

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete Phase 0 (hardware recon runbook) and Phase A (inventory and baseline) for porting Liter8 to iPhone11,4 (`d331ap`, T8020) on iOS 18.7.12 (`22H390`), producing the evidence table that gates Phase B resolver work.

**Architecture:** The swarm stages and extracts the 22H390 IPSW, then runs every existing Liter8 resolver family against the clean target binaries in parallel read-only slices, classifying each result per `FIRMWARE_SUPPORT_GUIDE.md` Phase A. No resolver code, fixtures, or workflow registry changes in this pass — those are Phase B+, driven by this pass's recorded evidence.

**Tech Stack:** Swift 6 CLI (`make release`), Liter8 `resolve`/`inspect`/`survey` commands, `ipsw` CLI for firmware download, Python test suites.

**Spec:** `docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md`

## Global Constraints

- **Execution boundary (`AGENTS.md`):** no `fw restore-cfw`, `fw boot`, `fw boot-rd`, `fw bootstrap`, `fw provision`, `fw finalize`, `fw setup-*`, raw `device/` provisioning, `idevicerestore`, USB transports, or any device-mutating step. Hardware actions are written into the runbook for the operator; agents never run them.
- **Semantic resolution:** resolve from the target binary; fixture offsets are never inputs; no weakened uniqueness checks, masks, or first-match selection; stop on ambiguous candidates.
- **Phase A only:** no fixtures, no `DeviceWorkflowRegistry` changes, no resolver code edits (`FIRMWARE_SUPPORT_GUIDE.md` Phase A rules).
- **Research privacy:** clean Apple binaries, extracted trees, and work directories stay out of commits. Only documents with derived facts (hashes, tables, classifications) are committed.
- **Identity:** the 22H390 IPSW serves iPhone11,2/11,4/11,6. Only the `d331ap` / chip `0x8020` / board `0x0A` identity is this port's target; ambiguity is recorded, never resolved by guessing.
- **Firmware identity comes from `BuildManifest.plist`, not the file name.**

## Review Focus

- Wrong-board identity selection (the 3-device IPSW): any analysis or guard value attributed to `iPhone11,2` or `iPhone11,6` rows must be flagged, not silently mixed into `d331ap` results.
- Resolver results misread as "supported": a resolver run that returns records for the wrong binary shape (iOS 27-era assumptions) must be classified `signature drift` or `missing`, never `works`.
- Extraction treated as authorization: a completed `fw prepare` is research-only and must not enable workflow commands; any attempt must be recorded as a violation, not a workaround.
- Stale/mixed binaries: every recorded offset/hash must name the exact input file and its SHA-256; a result without its input hash is not evidence.
- Guard values copied from n104: launchd/cache/Setup guards must be measured from the 22H390 rootfs, never reused from any iPhone 11 profile.

---

### Task 1: Build the release CLI

**Files:**
- Modify: nothing (build only)

- [ ] **Step 1: Build** — `cd <repo> && make release`
- [ ] **Step 2: Verify** — `.build/release/liter8 --help` exits 0. Record the commit SHA built (`git rev-parse HEAD`).

### Task 2: Stage and extract the 22H390 IPSW

**Files:**
- Create: `~/Documents/code/firmware-research/22H390/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw` (download, running)
- Create: extraction tree under the research-private work dir (via `fw prepare`)

**Interfaces:**
- Produces: `WORK_DIR` path passed to every later task; the extraction marker and `BuildManifest.plist`-reported identity (version `18.7.12`, build `22H390`, product types containing `iPhone11,4`).

- [ ] **Step 1: Confirm the download** — check `~/Documents/code/firmware-research/22H390/ipsw-download.log` (already running); if it died, re-run `ipsw download ipsw --device iPhone11,4 --build 22H390`. Verify the archive SHA-256 and record it.
- [ ] **Step 2: Extract** — with `WORK_DIR` under the research-private firmware-research dir: `IPSW_FILE=<ipsw> .build/release/liter8 fw prepare` (or `--file`). Must complete as extraction-only/research (expected: no workflow authorization for an unprofiled build).
- [ ] **Step 3: Verify identity** — record the reported product version/build, confirm `iPhone11,4` is among product types and that `d331ap`/`0x8020`/`0x0A` appears in build identities. Record the selected erase identity if one is uniquely determined; otherwise record the ambiguity (expected: none exists yet — no profile).
- [ ] **Step 4: Record** — hashes and sizes for every clean input used later (iBSS, iBEC, kernelcaches, DeviceTree, SEP, ramdisk, rootfs DMG paths from the manifest for `d331ap`).

### Task 3: Resolver baseline — parallel slices (swarm)

**Files:**
- Create: `docs/plans/IPHONE11_4_22H390_PHASE_A.md` (assembled table, Task 5)

**Interfaces:**
- Consumes: Task 2's extraction tree and recorded hashes.
- Produces: per-slice results, one classification per patch ID: `unchanged rule | signature drift | payload drift | ambiguous | missing`, with the exact command used, result count, target offset, and original bytes.

Slices (one read-only scout agent each, `shared` isolation):
- [ ] **3a iBoot/iBSS + iBEC** — run the iBoot resolvers (`resolve`/`inspect` on the extracted iBSS/iBEC) against the clean targets.
- [ ] **3b Kernelcache (normal + restore)** — run kernel resolvers against both kernelcaches; separately record whether the XNU `11417.140.69.706.66~1` fingerprint matches any embedded `KernelResolverProfileRegistry` entry (expected: no — record as evidence, do not guess a profile).
- [ ] **3c Userland** — run userland resolvers against the target userland images; list any that require mounting/decrypting first as "not measured" with the reason.
- [ ] **3d DeviceTree** — run DeviceTree resolvers on the `d331ap` DeviceTree.
- [ ] **3e Restore components** — restore ramdisk + trustcache related resolvers.
- [ ] **3f TXM/SPTM presence** — determine from the manifest whether A12/22H390 ships TXM/SPTM components at all; record presence/absence as measured fact.
- [ ] **Step: classify** — each slice records per-patch classification rows and returns them to the orchestrator; no slice edits code, fixtures, or the registry.

### Task 4: Guard measurement

**Interfaces:**
- Consumes: Task 2's extraction tree.
- Produces: the four guard values for `d331ap` (launchd SHA-256, launchd cache SHA-256 + daemon count, Setup `controllerNeedsToRun` count) and the printed experimental `DeviceWorkflowProfile` draft.

- [ ] **Step 1: Measure** — `.build/release/liter8 survey <extracted-dir> --guards` (~9 GB free needed, minutes; one agent, not parallelized — it mounts the rootfs).
- [ ] **Step 2: Record** — paste the printed profile verbatim into the Phase A doc; verify the identity rows are `d331ap`/`0x8020`/`0x0A`, and that no guard was copied from an n104 profile.

### Task 5: Phase A report assembly

**Files:**
- Create: `docs/plans/IPHONE11_4_22H390_PHASE_A.md` (final)
- Modify: `docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md` (state block only)

- [ ] **Step 1: Merge** — assemble all slice tables; resolve nothing ambiguous; list unresolved/ambiguous patch IDs explicitly.
- [ ] **Step 2: Cross-check** — every row names its input file and SHA-256; rows without input hash are dropped and listed as "not evidence".
- [ ] **Step 3: State block** — update the design doc's `## Current state` (resolvers measured X/Y, guards measured, next action = Phase B planning).
- [ ] **Step 4: Commit** — commit the two documents only (no binaries, no extraction artifacts).

### Task 6: Phase 0 hardware recon runbook (parallel with 2–5)

**Files:**
- Create: `docs/plans/IPHONE11_4_PHASE0_RUNBOOK.md`

**Interfaces:**
- Produces: operator-executable commands with expected outputs; no agent executes them.

- [ ] **Step 1: Write the runbook** — exact commands for: flashing `~/Documents/code/usbliter8/build/usbliter8.uf2` (RP2040, via picotool or UF2 mass-storage), entering DFU on XS Max, replugging to the RP2040, reading the virtual COM log, then from pwned DFU on the Mac: `irecovery -q` (serial with `PWND:[usbliter8]`, `CPID:8020`), iBoot version queries, and the 3-consecutive-success bar with a results log table. Expected outputs for every step; failure paths (LED red / no PWND) with what to record.
- [ ] **Step 2: Commit** — commit the runbook; the operator decides when to run it.

### Task 7: Phase B planning gate (report, no code)

- [ ] **Step 1: Orchestrator reports** — Phase A evidence summary + proposed Phase B task split (which resolver families need new signature/payload variants, which are shared semantic rules) returned to the parent thread for the next plan. No implementation without that follow-on plan.
