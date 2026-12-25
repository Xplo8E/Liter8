# Plan: Hybrid iOS 27 RootHide Mode + Selectable Package Manager (`sileo` / `irisin` / `both`)

**Status:** Approved for parallel implementation  
**Hardware status:** Host/unit/integration verified only; all on-device execution (RootHide hybrid iOS 27, Irisin `v5.1.11`, A12 `22H390` PPL, A13 iOS 27 TXM) remains **hardware-unverified** until operator-directed bring-up.  
**Primary research:** [`docs/research/IRISIN_PACKAGE_MANAGER.md`](../research/IRISIN_PACKAGE_MANAGER.md)

---

## Goals & Requirements

1. **Selectable Package Manager (`--pkg-manager <sileo|irisin|both>`):**
   - `PackageManager` enum in `Sources/Liter8Core/Firmware/PackageManager.swift` mirroring `JailbreakMode.swift` (`sileo`, `irisin`, `both`, `environmentKey = "LITER8_PKG_MANAGER"`).
   - Resolution default:
     - **iOS 27+** (major product version `>= 27`) or **hybrid iOS 27** (`action == "hybrid-provision"`, `LITER8_HYBRID_IOS27 == "1"`, or `Ramdisk/liter8-boot.json` declaring `kernelPlan == "boot-hybrid-sep"`): defaults to **`irisin`**.
     - **iOS 18 homogeneous** (`22H390` without hybrid): defaults to **`sileo`** (preserves 100% existing behavior unless `--pkg-manager irisin` or `--pkg-manager both` is explicitly passed).
   - Wired into `fw bootstrap`, `fw provision`, `fw finalize`, and `fw hybrid-provision` in `Sources/Liter8CLI/FirmwareCommands.swift`.
   - `FirmwareScriptRunner.swift` unconditionally scrubs inherited `LITER8_PKG_MANAGER` and explicitly forwards the resolved value only for those four actions.

2. **Irisin (`Lakr233/Irisin` `v5.1.11`) Pinning, Fetch/Sanitization & Finalize Deployment:**
   - Pin real upstream `v5.1.11` assets in `device/irisin.pin`:
     - Rootless (`iphoneos-arm64`): `wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb`, SHA-256 `46d8bc6d341799fbb62946481801cf091483d35e7ac4451c40f8d960e64308db`, `5232192` bytes.
     - RootHide (`iphoneos-arm64e`): `wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb`, SHA-256 `fc2ab90a57c713dae973bad016fd172b03c3637b37f3f70c309aefad24451740`, `5232736` bytes.
   - `device/fetch_payloads.sh`:
     - Validate `LITER8_PKG_MANAGER` (`sileo|irisin|both`, default `sileo` for standalone invocations).
     - Fetch, hash-verify, verify `DEBIAN/control` (`Package: wiki.qaq.irisin`, `Version: 5.1.11`), verify zero `get-task-allow` across all 4 executables (`irisin`, `irisind`, `irisin-install`, `irisin-cli`).
     - In RootHide mode: strip `/var/jb/usr/lib` from `irisin` `LC_RPATH` (retaining `@loader_path/.jbroot/usr/lib`), re-sign ad-hoc with `ldid -Cadhoc` preserving extracted entitlements, run `roothide_fixlinks.py`, and verify with `codesign -v` / `codesign -dv` (`flags=0x2(adhoc)`).
     - In rootless mode: preserve entitlements and verify ad-hoc signature (`ldid -Cadhoc` + `codesign -v` / `codesign -dv`).
   - `scripts/device_provision.py` & `device/finalize.sh`:
     - Forward `LITER8_PKG_MANAGER` (`sileo|irisin|both`, default `sileo`).
     - Keep `sileo` behavior 100% unchanged when `LITER8_PKG_MANAGER=sileo`.
     - For `irisin` / `both`: verify pinned SHA-256, stage & `dpkg -i` `irisin.deb`, overlay host-sanitized `Applications/irisin.app` (using uncompressed `tar` + Procursus `tee`/`cp` + `.jbroot -> ../../.jbroot` + `apt-mark hold wiki.qaq.irisin` in RootHide mode), verify `--check` state, and run one-time `uicache -p "$JBROOT/Applications/irisin.app"` guarded by `$JBROOT/.liter8-irisin-registered`.

3. **RootHide Integration for Hybrid iOS 27 (`--jb-mode roothide`):**
   - `device/hybrid27fix/l8hybrid27.c`:
     - Resolve `<jbroot>/.liter8-hybrid27` and `<jbroot>/.liter8-hybrid27-product` dynamically via `../common/l8_jbroot.h` (pure C, PPL-safe, zero ObjC/CF/Foundation linkage), alongside `/usr/lib/.liter8-hybrid27-pid1`.
     - Zero hardcoded `/private/var/jb` leaks in RootHide mode.
   - `device/launchdhook/lhook.c`:
     - Update `hybrid27_should_inject(const char *jbroot)` (and PID 1 `sysctlbyname` marker check) to resolve `<jbroot>/.liter8-hybrid27` dynamically instead of hardcoded `/private/var/jb/.liter8-hybrid27`.
   - `Sources/Liter8CLI/FirmwareCommands.swift` & `FirmwareScriptRunner.swift`:
     - Add `--jb-mode <rootless|roothide>` to `fw hybrid-provision` and `"hybrid-provision"` to `jailbreakModeActions`.
   - `scripts/device_hybrid_provision.py` & `device/sshrd_hybrid_transplant.sh`:
     - Honor `LITER8_JB_MODE=roothide`: discover unique valid `.jbroot-<16HEX>` under `/mnt2/containers/Bundle/Application/` (fail closed on `/mnt2/jb` conflict, symlink, multiple/zero roots, or invalid XOR checksum), arm `<jbroot>/.liter8-hybrid27` (never creating `/mnt2/jb`), and disarm both System and `<jbroot>` markers on `--rollback`.

---

## Parallel Implementation Partition (Zero File Overlap)

| Worker | Scope | Owned Files |
| --- | --- | --- |
| **Worker A** | Swift `PackageManager`, `--pkg-manager`, `fw hybrid-provision --jb-mode`, CLI/Runner & Swift/shell tests | `Sources/Liter8Core/Firmware/PackageManager.swift`, `Sources/Liter8CLI/FirmwareCommands.swift`, `Sources/Liter8CLI/FirmwareWorkflowRunner.swift`, `Sources/Liter8CLI/FirmwareScriptRunner.swift`, `Tests/Liter8CoreTests/Firmware/PackageManagerTests.swift`, `Tests/cli_assert.sh`, `Tests/fw-workflow-integration.sh` |
| **Worker B** | Dynamic `<jbroot>` hybrid markers in C + SSHRD/Python + tests | `device/hybrid27fix/l8hybrid27.c`, `device/launchdhook/lhook.c`, `device/sshrd_hybrid_transplant.sh`, `scripts/device_hybrid_provision.py`, `Tests/l8hybrid27-tests.py`, `Tests/lhook-session-tests.py`, `Tests/hybrid-provision-tests.py` |
| **Worker C** | `device/irisin.pin`, `fetch_payloads.sh`, `finalize.sh`, `device_provision.py` + tests | `device/irisin.pin`, `device/fetch_payloads.sh`, `device/finalize.sh`, `scripts/device_provision.py`, `Tests/irisin-workflow-tests.py`, `Tests/roothide-workflow-tests.py` |
| **Worker D** | Documentation sync | `docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md`, `docs/ROOTHIDE_MODE.md`, `README.md` |

---

## Verification Gate

Run and record exact exit codes (redirected to log files, never masked by pipes):
1. `make release`
2. `make test`
3. `LITER8_FIXTURE_ROOT=/Users/tretrauit/Documents/code/firmware-research/22H390/fixture-root swift test -c release --filter Release22H390FixtureTests`
4. `python3 Tests/l8hybrid27-tests.py`
5. `python3 Tests/lhook-session-tests.py`
6. `python3 Tests/hybrid-provision-tests.py`
7. `python3 Tests/hybrid-rootfs-tests.py`
8. `python3 Tests/irisin-workflow-tests.py`
9. `python3 Tests/roothide-workflow-tests.py`
10. `python3 Tests/boot_artifacts_sep_tests.py`
11. `zsh Tests/cli_assert.sh .build/debug/liter8`
12. `bash Tests/fw-workflow-integration.sh`
