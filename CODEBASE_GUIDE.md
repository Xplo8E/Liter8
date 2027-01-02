# Liter8 codebase guide

For someone about to change the code. [README.md](README.md) covers using it.

Start with the [contribution guide](docs/CONTRIBUTING.md) for branch selection, PR scope and evidence expectations.

Swift decides, Python plumbs. Swift picks the firmware profile, parses the binary formats, works out where each patch goes, checks the bytes before writing, and signs the artifacts. Python mounts images, moves files, calls the external tools and walks the device through each stage. No offsets in the Python, no `device_class` branches either.

## What's where

| Path | What it holds |
| --- | --- |
| `Sources/Liter8CLI` | argument parsing, workflow dispatch |
| `Sources/Liter8Core/Binary` | ARM64, Mach-O, ObjC, byte primitives, read-only inspection |
| `Sources/Liter8Core/Firmware` | IPSW, profile context, IMG4/IM4P, resources, venv |
| `Sources/Liter8Core/Patching` | patch records, manifests, guarded writes |
| `Sources/Liter8Core/Profiles` | signature and payload variants |
| `Sources/Liter8Core/Resolvers` | per-component patch discovery |
| `Tests/Liter8CoreTests` | same split as Sources |
| `fixtures/<build>/<board>` | exact-build oracles |
| `scripts` | the Python: mounting, staging, signing, tool calls, device sequencing |
| `device` | what gets installed on the phone from SSHRD (including `device/reboot/` for `l8reboot`), and the scripts that do it |
| `payloads` | `ssh.tar.gz` and the sftp entitlements, both hash-pinned |
| `tools` | `usbliter8ctl`, plus `ldid`/`gtar`/`sshpass` fallbacks for hosts without them, plus the `idevicerestore` `make setup` builds |
| `docs` | porting procedure, design notes, device evidence |
| `scripts/hybrid_*` | hybrid rootfs bundle, Mach-O, VirtualAudio, wireless and board-asset helpers |
| `device/hybrid27fix` | `l8hybrid27.dylib`, the marker-gated iOS 27 compatibility interposer |

## Where a command goes

`Sources/Liter8CLI/main.swift` reads the first argument and branches. `resolve`, `apply`, `verify`, `survey` and `inspect` load a `BinaryImage` and go straight into `Liter8Core`. Anything under `fw` goes through `FirmwareWorkflowRunner`, which writes a semantic context file and then hands off to the matching Python helper.

`survey --guards` is the one exception: it runs the sweep in Swift, then calls `scripts/measure_guards.py` to read the pre-boot guards off the root filesystem, because the decrypt and mount already live in `rootfs.py`.

`fw prepare` is the exception. It never touches Python.

## The pieces worth knowing

`BinaryImage` does bounded reads, pattern searches and holds the patch input.

`ARM64` decodes instructions and answers boundary questions. On a BTI build that matters more than it sounds: `functionEntry` and `functionStart` give you what a `BL` targets, `stubStart` gives you where a replacement stub can safely be written. They are the same address on a build without landing pads, which is why beta 4 never exercised the difference.

`BinaryInspector` is read-only. Segments, strings, xrefs, functions, calls, disassembly, ObjC methods, masked patterns. It exists for the hour you spend working out why a signature stopped matching.

`MachOLayout` and `ObjCMetadata` handle userland structure.

`IPSWManifest` holds firmware identity and `DeviceWorkflowRegistry`. `JailbreakMode` and `JBRand` (`Sources/Liter8Core/Firmware/JailbreakMode.swift`) model the default `rootless` layout and opt-in `roothide` `.jbroot-<16HEX>` checksummed naming. `IPSWUnzip` does archive preflight, extraction and verification. `FirmwareArtifact` and `IMG4Signing` handle the containers natively.

`KernelResolverProfileRegistry` maps an embedded XNU fingerprint to signature and payload variants. It stores no resolved offsets, and an unknown fingerprint returns nothing rather than a near miss.

`GuardedPatchApplier` preflights the whole plan before it writes a byte, which is where the pre-image guards are enforced.

## What a firmware run does

1. Read the IPSW manifest, select exactly one workflow profile.
2. Extract to staging, verify the inventory.
3. Map semantic component names onto the manifest's paths.
4. Resolve and guard every site. `apply --records-out` emits records from that same pass rather than resolving twice.
5. Patch and sign into a staging set.
6. Verify the output hashes, publish the set atomically.
7. Send the restore, SSHRD or normal-boot sequence.

For an already-booted jailbroken device, `fw userspace-reboot [--check]` validates the prepared `BuildManifest.plist` via `FirmwareWorkflowRunner` (requiring `--board` on multi-board IPSWs, e.g. `--board d331pap` on reviewed iPhone XS Max `22H390`, plus `--experimental` for experimental boards such as `d331ap`) before dispatching through `scripts/device_userspace_reboot.py` to verify and run `/usr/local/bin/l8reboot` over normal-boot SSH. `l8reboot` checks `uname.version` for `/PATCHED_ARM64_` and restarts userspace via `reboot3(RB2_USERREBOOT)` while preserving the active patched kernel, trustcaches, and PPL/TXM state (permissive TXM on A13 iOS 27; PPL without TXM/SPTM on A12 `T8020`) without the Mac or RP2350. The userspace-reboot path itself is **hardware-unverified** (see [docs/runs/UNTETHERED_RUNBOOK.md](docs/runs/UNTETHERED_RUNBOOK.md)); a full reboot still requires step 7 (`fw boot`) from pwn DFU.

Opt-in RootHide mode (`--jb-mode roothide`, **device-tested**, full feature parity with rootless mode; default `rootless`) is scoped to `fw bootstrap`, `fw provision`, `fw hybrid-provision`, `fw finalize`, `fw setup-shell`, `fw setup-debugger`, and `fw userspace-reboot`, plus post-boot management under `fw roothide` (`status`, `blacklist`, `varclean`, `rerandomize`). `device/common/l8_jbroot.h` provides pure-C runtime `<jbroot>` and AppGroup secondary-container discovery (`l8_jbroot_discover`, `l8_jbroot_discover_secondary`) and `dladdr()` shim resolution (`l8_jbroot_from_dso`), `device/launchdhook/lhook_blacklist.h` handles pure-C XML/`bplist00` app blacklisting and `RootHideConfig.plist` whitelist/blacklist policy (`lhookctl blacklist`), `device/roothidehooks/` provides pure-ObjC PPL-safe `SpringBoard`/`lsd` hiding hooks (marker-gated by `<jbroot>/.liter8-roothide-hooks`), `device/cfprefshook/` provides a RootHide-only marker-gated `cfprefsd` preference-redirection hook (`.liter8-cfprefsd-hook`, automatically dormant on A12 `T8020` PPL), `device/libroot/` supplies a `libroot.dylib` compatibility shim, `device/roothide/` provides System-volume `/usr/local/bin/l8roothide` (`status`, `varclean`, `rerandomize`), and `device/roothide_fixlinks.py` / `device/tweaksign/roothide-fixlinks.sh` maintain `@loader_path/.jbroot` symlinks without kernel R/W `dyldhook`; see [docs/ROOTHIDE_MODE.md](docs/ROOTHIDE_MODE.md).

## Hybrid iOS 27 userland on the 22H390 kernel

The hybrid path boots the iOS 27.2.1 (`24B156`) userland on the A12 `22H390` boot chain, kernel and hardware SEP. `HybridWorkflowRegistry` in `Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift` lists the supported pairings. `iphone11,6-d331pap-22H390+24B156` pairs the reviewed XS Max `22H390` boot profile with the iPhone 12,5 (`d431ap`) `24B156` userland profile. Selecting it requires `--experimental`, both IPSW identities, and an explicit board when either IPSW is multi-board. `fw hybrid-profiles` prints the registry.

Patch discovery stays in Swift:

- Kernel plan `boot-hybrid-sep` (`KernelBootHybridSEPResolver` in `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`) extends `boot-sep` with an AKS passthrough and the `KernelHybrid*Resolver` set. The resolver covers shared-region size, sandbox profiles, Mach IPC, sysctl, IOMFB, IOGPU, IOSurface transactions, Skywalk, HID events, BatteryPack, haptics, workloop flags, DevMotion, wake gestures, developer mode and VM flags. Duplicate offsets fail the plan.
- DeviceTree plan `normal-hybrid-sep` (`DeviceTreePatchKind.normalHybridSEP` in `Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift`) extends `normal-sep` with `/product/unique-model` and AMFI trust-cache loads.
- Shared cache plans `dsc-a12-va-mask`, `dsc-a12-baseband-boot-strategy`, `dsc-a12-telephony-capabilities`, `dsc-a12-camera-caps-data`, `dsc-a12-camera-caps-avf`, `dsc-a12-camera-caps-cm`, `dsc-a12-camera-cva-cm` and `dsc-unencrypted-splashboard-protclass` live in `Sources/Liter8Core/Resolvers/Userland/DyldSharedCache*.swift` and dispatch through `Sources/Liter8CLI/Support.swift`.

Python builds and stages the bundle:

- `scripts/hybrid_rootfs.py` has six subcommands: `validate-userland`, `stage-cryptex`, `donor-overlay`, `prepare-bundle`, `pack-root-tar`, `verify-bundle`. It validates the userland against the same guards as the boot profile, stages Cryptex1 Preboot without a `cryptex1` canary, and records the donor overlay manifest. `scripts/hybrid_board_assets.py` supplies board assets derived from the registry. `scripts/hybrid_macho_fix.py` rebuilds standalone Mach-O images from a shared cache, `scripts/hybrid_virtualaudio_fix.py` restores the A12 audio product entries and telemetry check, and `scripts/hybrid_wireless_overlay.py` adds the BCM4377 firmware missing from the donor.
- `scripts/device_hybrid_provision.py` validates `hybrid-bundle.json` and calls `device/sshrd_hybrid_transplant.sh` inside SSHRD. The script refuses non-SSHRD mounts, resolves APFS targets at run time, refuses a `cryptex1` canary, verifies every staged file with SHA-256 on readback, and supports `--check` and `--rollback`.
- `device/hybrid27fix/` produces `l8hybrid27.dylib`, a marker-gated pure-C interposer. It needs no inline executable-page patches because the A12 PPL rejects them. Its README documents the interposed functions and marker contract. `device/fetch_payloads.sh` builds or stages it with the other payloads.

The operator sequence and recovery steps are in [docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md](docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md).

## Supported builds

Thirty-two `DeviceWorkflowProfile` entries. Thirteen are iPhone 11 `n104ap`;
eleven are `.reviewed` after device runs, plus iPhone XS Max (`iPhone11,6` /
`d331pap`) on iOS 18.7.12 (`22H390`, A12 T8020 PPL without TXM/SPTM) for
twelve `.reviewed` profiles total:

| Build | Version | Board | State |
| --- | --- | --- | --- |
| `22H390` | 18.7.12 | `d331pap` (iPhone XS Max) | reviewed |
| `24A5390f` | 27.0 beta 4 | `n104ap` (iPhone 11) | reviewed |
| `24A435` | 27.0 | `n104ap` (iPhone 11) | reviewed |
| `24A446` | 27.0.1 | `n104ap` (iPhone 11) | reviewed |
| `24B5084k` | 27.2 beta 1 | `n104ap` (iPhone 11) | reviewed |
| `24B5089g` | 27.2 beta 2 | `n104ap` (iPhone 11) | reviewed |
| `24B5099f` | 27.2 beta 3 | `n104ap` (iPhone 11) | reviewed |
| `24B5110a` | 27.2 beta 4 | `n104ap` (iPhone 11) | reviewed |
| `24B119` | 27.2 | `n104ap` (iPhone 11) | reviewed |
| `24B156` | 27.2.1 | `n104ap` (iPhone 11) | reviewed |
| `24C5037i` | 27.3 beta 1 | `n104ap` (iPhone 11) | reviewed |
| `24C101` | 27.3.1 | `n104ap` (iPhone 11) | reviewed |

The other two `n104ap` entries (`24C69` and `24D5036h`) are `.experimental`.
Sixteen Pro and Pro Max entries (`d421ap`/`d431ap`) are `.experimental` across
`24A437`, `24A446`, `24B119`, `24B156`, `24C5037i`, `24C69`, `24C101` and
`24D5036h`, plus `iPhone11,4` (`d331ap`) on `22H390`. The iPhone SE 2nd
generation `24B156` entry is also `.experimental` pending broader validation.
(Because `22H390` is a multi-board IPSW, `d331pap` still requires `--board
d331pap`, without `--experimental`.)

`supports()` requires an exact build match, so anything else fails at `fw prepare`.

Resolver profiles are a separate list and do not line up one to one. `ios18_7_12-22H390-d331` matches the `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020` kernelcache shared by `22H390` (`d331ap`/`d331pap`), registering T8020 PPL trust-cache and restricted-entitlements variants (no TXM/SPTM) alongside the `22H390` ACM family. `ios27-24A435-n104ap` covers `24A435`, `24A437` and `24A446` because the kernels share an XNU fingerprint, and `ios272-24B119-n104ap` covers all three 24B119 boards plus `24B156` for the same reason: `kernelcache.release.iphone12` and `kernelcache.release.iphone12b` are different artifacts that embed the same XNU string, so they cannot be given separate profiles without making `detect` ambiguous. 24B156 joined that profile's `builds` because its kernelcache is byte-identical to 24B119's apart from UUID/version metadata and every kernel plan resolves to identical records on both. `ios273b1-24C5037i-n104ap` is the same situation again for 27.3 beta 1: both kernelcaches were measured (every applicable plan resolves on each) and the full userland set resolves against each board's own ramdisk and root filesystem. The n104 device entry is reviewed after a full device run; the Pro boards behind it stay experimental. `ios27-beta2-24A5370h-d421ap` exists only as a credential-manager signature reference for `d421ap`/`d431ap`, with no workflow behind it. A resolver profile existing says nothing about whether the device workflow is supported.

`.experimental` means the profile has not completed device validation. `fw
prepare` and every prepared device action refuse such a build unless
`--experimental` is passed. The Pro, Pro Max, and `d331ap` `22H390` oracles
were measured from their own root filesystems, but those boards have no device
run. The SE entry has one contributor run and remains experimental pending
broader validation.

## Flags and environment

- `--file`, then `IPSW_FILE`: the input IPSW.
- `--work-dir`, then `WORK_DIR`, then cwd: where mutable state lands.
- `--board`: select a board on multi-board IPSWs (e.g., `d331pap` / `d331ap`, or `d421ap` / `d431ap`).
- `--experimental`: opt into a profile that has not finished device validation.
- `--serial`: add `serial=3` to the artifact being built, moving the kernel console to UART. Per artifact, because the literal is baked in at build time.
- `--ticket`: supply an IM4M instead of using the captured one (`fw get-boot` only; `fw get-rd` signs nothing and `fw boot-rd` mints its own).
- `--irecovery`: the project's custom build, required for every boot command.
- `--idevicerestore`: override the pinned binary. Development only.
- `--rootfs`: a root filesystem you mounted yourself.
- `--records-out`: write the records from this same guarded apply.
- `--resource-dir`, `--check`: resource override, and inspect a phase without changing it.
- `--jb-mode <rootless|roothide>`: jailbreak layout (default `rootless`; `roothide` opt-in, **device-tested** with full feature parity with rootless mode), scoped strictly to `bootstrap`, `provision`, `hybrid-provision`, `finalize`, `setup-shell`, `setup-debugger`, and `userspace-reboot`.
- `LITER8_SELF`: the CLI path, exported to the Python helpers.
- `LITER8_JB_MODE`: scrubbed from the inherited environment by `FirmwareScriptRunner` and set explicitly only for the six `--jb-mode` actions.

## Build and test

```sh
make setup
make
.build/debug/liter8 profiles
.build/debug/liter8 fw actions
```

`make test` is the edit loop. `make test-fixtures` runs the optimized exact-build verification. `make test-full` is everything optimized except the deliberately uncached production composition, which is what `make test-e2e` runs on its own. `make integration` covers the Swift-to-Python handoff as well as the host-verified RootHide test suites (`Tests/l8-jbroot-tests.py`, `Tests/roothide-fixlinks-tests.py`, `Tests/roothide-workflow-tests.py`, `Tests/lhook-roothide-tests.py`, and `--host-test-only` harnesses for `device/roothidehooks`, `device/cfprefshook`, `device/libroot`, and `device/roothide`). `make check` runs the lot.

Fixture-backed tests need real Apple binaries, which are not in this repo. Point `LITER8_FIXTURE_ROOT` at a private tree and they wake up; leave it unset and they skip.

Use the release build for repeated full-image scans. Debug kernelcache work is slow enough to notice.

```sh
make release
.build/release/liter8 resolve kernel restore /path/to/kernelcache.raw
```

External pieces: Capstone for ARM64 decoding, the vendored `libimg4-spm` for containers, a pinned `idevicerestore` built by `make setup`, macOS `hdiutil` and `aea` for disk images and encrypted firmware, 7-Zip for ZIP64 extraction, and Python 3 in a venv Liter8 manages itself.

## Words used here

- **Profile** is overloaded, so read which one. A *resolver profile* maps a kernel fingerprint to signature and payload variants. A *workflow profile* says this exact IPSW and board may run the full device workflow.
- **Signature variant**: masked instructions that locate a target.
- **Payload variant**: the bytes written once it is located.
- **Fixture manifest**: an exact-build oracle holding input and output hashes plus the expected records. It is checked against, never read from.
- **Plan**: a named group of related resolvers.
- **SSHRD**: the SSH-capable restore ramdisk.

## Known gaps

`fw get-boot` and `fw get-rd` rebuild far more than they need to.

Normal Apple pairing is still not lined up with the Wi-Fi and Dropbear SSH path.

Redistribution terms for the third-party binaries under `tools/` have not been audited.

## Reading order

1. `README.md`
2. `Sources/Liter8CLI/main.swift`
3. `Sources/Liter8CLI/FirmwareWorkflowRunner.swift`
4. `Sources/Liter8Core/Firmware/IPSWManifest.swift`
5. `docs/FIRMWARE_SUPPORT_GUIDE.md`
6. one folder under `Sources/Liter8Core/Resolvers`
7. `Sources/Liter8Core/Patching/GuardedPatchApplier.swift`
8. `docs/ADDING_FIRMWARE_SUPPORT.md`
9. `docs/plans/IOS_27_24A435_RC_PATCHES.md`
